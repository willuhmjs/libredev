# Runtime IdP-sync administration — phased implementation plan

Date: 2026-12-23. Plan-only report: no production code, generated files,
migrations, or route stubs were touched. Everything below is a design and
slice breakdown for a future implementation lane (or lane family).

Behavioral reference: `/home/will/git/coder/enterprise/coderd/idpsync.go`
plus `coder/coderd/idpsync/*` and `coder/coderd/database/queries/user_links.sql`
(read-only behavioral references; `LICENSE.enterprise` respected — every
artifact below is designed independently against libredev's own config,
RBAC, audit, HA, client, and Svelte architecture).

## 0. Audit finding this plan answers

IdP reconciliation exists today only as **static boot configuration**:
`oidc.group_sync.*` is parsed once by
`GroupSyncSettings::from_config` (`crates/libredev-server/src/oidc/reconcile.rs:100`)
and frozen into `OidcSettings` (`oidc/mod.rs:89`) inside the process-wide
`OidcService`. There is **no runtime administration**: no deployment- or
organization-scoped runtime settings, no mapping diff operations, no
effective per-organization resolution, no claim-field/value discovery, and
no RBAC surface to manage any of it. An operator who wants to change a
mapping must edit config and restart every replica.

Already active in **another lane** and *not* in scope here (see §7 for the
explicit separation): the self-service merged-claims read
`GET /api/v1/users/me/oidc-claims` (`oidc/handlers.rs:96` →
`personal_oidc_claims`, typed client `libredev-client/src/oidc_claims.rs`).

## 1. Current architecture (verified anchors)

Server:

- `oidc/mod.rs` — `OidcSettings::from_deployment` (boot-only mapping from
  `libredev_config::OidcConfig`), `OidcService` (one `Arc<Inner>` per
  process, immutable `settings`), `group_matches` path/segment matching.
- `oidc/reconcile.rs` — the whole engine: `GroupSyncSettings` (enabled,
  `group_bindings` `CLAIM_GROUP=ORG:GROUP`, `role_bindings`
  `CLAIM_GROUP=ORG:ROLE[+ROLE]`, `organization_field`,
  `organization_mapping`, `default_organization`, `auto_create_groups`,
  `suspend_unassigned`); pure `plan()` / `desired_from_claims()`;
  `sync_user()` applying joiner/mover/leaver deltas tagged
  `source = 'oidc'` (migration `0043_oidc_group_sync.sql`) in one
  transaction with same-tx audit (`record_sync_audit`) and post-commit
  `invalidate_role_cache()` + `auth_store.revoke_all_for_user` on
  suspension. Suspension never touches site-`owner` accounts and refuses
  the sign-in; a non-suspend failure rolls back and the login continues.
- `oidc/handlers.rs` — callback Step 8.5 (`:585`–`:640`): sync runs after
  identity resolution/refresh, **before** the Step 9 MFA
  (`mfa.primary_outcome`) pending handoff and session issuance.
- `oidc/store.rs` + migration `0001` — `user_identities(method='oidc',
  issuer, external_id, claims jsonb, oauth_* token columns envelope-encrypted)`.
  The `claims` column holds the merged verified claims snapshot refreshed
  on every login (`UPDATE_IDENTITY`); token columns are separate and
  encrypted — claim discovery must never read them.
- `users/bootstrap.rs` — builtin roles materialized per org; the owner
  role gets the site wildcard in `role_grants`; `users/custom_roles/model.rs`
  owns `PERMISSION_CATALOG` (the org-role grantable set, validated at
  `model.rs:316`) and `RESERVED_ROLE_NAMES`.
- `authorization/` — string-typed resource catalog (`model.rs`
  `pub mod resources`), `Authorizer::require` funnel, `Scope` PAT
  intersection (`Resource::scope_address`), process role-cache with global
  epoch (`resolve::invalidate_role_cache`).
- `authn/store.rs` — the PAT scope vocabulary single-source-of-truth:
  `SCOPE_*` consts, `SCOPE_ALIASES`, `MINTABLE_SCOPES` (also the RFC 9728
  `scopes_supported` list), `scope_pair` mapping each scope onto
  `(resource_type, action)`; `authn::scope_contract` proves every
  `require_scope(...)` literal is mintable and mapped.
- `ha/cache_sync.rs` + migration `0039_ha_control_plane.sql` — durable
  `coordination_state('role_cache')` epoch bumped by statement triggers,
  `pg_notify libredev_role_cache`, LISTEN supervisor adopting epochs
  monotonically with a re-read after reconnect and a 60 s TTL backstop.
- `sharing_policy/*` (migration `0046`) — the precedent for an org-scoped
  **runtime settings** surface: `{organization}` id-or-name resolution
  (`users::store::resolve_organization`), scope+RBAC gate, row lock,
  same-transaction audit diff (`AuditEvent::from_auth(...).with_diff_map`)
  + outbox, `AuditResourceType::from("organization_sharing_settings")`.
- `meta.rs` — `GET /deployment/config` precedent: scope `read` +
  `deployment_config` resource + a redacted option catalog.
- `router.rs::api_router_with_auth` — one `.merge(...)` line per lane;
  `tests/openapi_inventory.rs` MANIFEST classifies every router fn
  (`Mount::Api` / `Mount::Excluded`); the sharing lane proved a lane may
  land `Excluded` and file a promotion ask instead of regenerating
  `openapi.json` / `types.gen.ts`.
- Settings precedent: 0001 `settings(key, value, updated_at)` text KV is
  already the durable runtime-config store for oauth2 toggles, quiet hours,
  rollup cursors. It has **no revisions**, which is why this plan lands a
  dedicated versioned table instead of raw KV rows (§3.1).

Client + web:

- `libredev-client` — thin typed methods per surface
  (`deployment.rs`, `oidc_claims.rs`, ...) over `reqwest`; wire DTOs live
  in `libredev-types` (`types::oidc_claims`, `types::deployment`).
- `site` — Svelte 5 + `@tanstack/svelte-query`; per-lane API modules with
  hand-maintained type mirrors (`lib/api/organization-sharing.ts` header
  states "`types.gen.ts` is generated and stays untouched"), query/mutation
  factories under `lib/api/queries/`, pages under
  `routes/(app)/organizations/settings/...` (sharing page precedent, with
  revocation-confirm pattern) and `routes/(app)/system/...` for
  deployment-wide views; `QueryState`/`EmptyState` shared components.
- Reports to coordinate with: `oidc-reconciliation-lane.md` (this engine's
  contract), `workspace-sharing-policy-lane.md` (settings-lane shape),
  `migration-coordination.md` (last prefix `0051`; this plan claims `0052`),
  `security-grep-gates-lane.md` (whole-statement `&'static str` SQL rule).

## 2. Coder behavioral summary (reference only)

From the reference files (all re-expressed in libredev terms below):

- Route family per scope: full replacement on the collection path
  ("any field you omit resets"), `/config` (scalar config fields only,
  mapping preserved), `/mapping` (add/remove diff; an entry in both
  `add` and `remove` ends up removed). `ApplyMappingDiff` applies adds
  before removes and keeps a key with an empty list when its last value
  is removed.
- Org-scope routes for group sync and role sync
  (`/organizations/{org}/settings/idpsync/{groups,roles}[.../config|/mapping]`);
  deployment-scope routes for organization sync
  (`/settings/idpsync/organization[...]`).
- Claim discovery: distinct top-level keys of stored merged claims, and
  distinct string values of one requested field (string-or-string-array
  only, non-string array elements filtered), optionally scoped to one
  organization's members; empty `claimField` → 400.
- RBAC: dedicated `idpsync_settings` object type with `read` + `update`,
  org-scoped via `InOrg`, plus PAT scope names
  `idpsync_settings:read` / `idpsync_settings:update`; organization-admin
  holds both in-org, site admins hold it globally.
- Delegation safeguard: role-sync setting writes first require
  `idpsync_settings.update` **and** re-authorize every changed role-mapping
  row against `assign_org_role.update` — a mapping editor can only add or
  remove role grants they could assign manually.
- Writes happen under a system-restricted DB context with the caller's
  authorization checked at the API layer; audit carries old/new structs.

## 3. Design

### 3.1 Versioned durable settings with static-config fallback (§1 of the brief)

New migration `0052_idpsync_runtime_settings.sql` (claim via
`reports/migration-coordination.md`; Down mirror test per the 0039/0049
convention):

```sql
CREATE TABLE idpsync_settings (
  organization_id uuid  NOT NULL,              -- SITE_ROLE_SENTINEL nil uuid = deployment scope
  kind            text  NOT NULL,              -- 'organization_sync' | 'group_sync' | 'role_sync'
  document        jsonb NOT NULL,              -- versioned typed doc, {"v":1, ...}
  revision        bigint NOT NULL DEFAULT 1,   -- optimistic concurrency, bumped per write
  updated_by      uuid NOT NULL,
  updated_at      timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (organization_id, kind),
  CHECK (kind IN ('organization_sync','group_sync','role_sync'))
);
```

- The nil-uuid site sentinel matches `role_assignments.organization_id`
  precedent (`users::SITE_ROLE_SENTINEL`), so no nullable-key surprises.
- `kind` is a closed CHECK vocabulary; `document` carries an explicit
  schema version (`"v": 1`). A read encountering an unknown `v` treats the
  surface as **disabled + error log** (fail closed), never guesses.
- Validation lives at **write time** only (mirroring today's fail-closed
  boot parse): the API refuses to store a malformed doc, so the login-path
  read path only ever sees docs the API accepted. Shape is structured JSON
  (arrays of `{given, gets}` binding objects), not the comma-separated
  config strings — the existing parsers are refactored so both config
  strings and structured docs parse into the same `GroupBinding` /
  `RoleBinding` / `(String, String)` types (`reconcile.rs` keeps ownership
  of those types).
- Document sets per kind:
  - `organization_sync` (deployment row only): `enabled`, `field`
    (org claim field), `mapping` (claim org value → organization name),
    `assign_default`, `default_organization`, `suspend_unassigned`.
    This is the runtime twin of the static `oidc.group_sync.*` deployment
    surface.
  - `group_sync` (deployment row = defaults; per-org rows = overrides):
    `field` (group claim field), `mapping` (claim group → group name in
    that org), `regex_filter`, `auto_create_missing_groups`.
  - `role_sync` (per-org; deployment row optional as default-off):
    `enabled`, `field`, `mapping` (claim value → org-scope role name).
- **Boot fallback**: absence of a deployment row resolves to exactly today's
  static `oidc.group_sync.*` behavior — `GroupSyncSettings::from_config`
  output stays the base. The row, when present, *replaces* the static
  section wholesale (no field-by-field blending at this level, so operators
  get one unambiguous "runtime wins, else config" rule). Per-org rows
  override the deployment row only for their own kind inside their own
  organization.
- **Effective per-organization resolution** (new pure module, e.g.
  `oidc::settings`): `resolve(deployment_row, static_config, org_rows) ->
  EffectiveSync` where `EffectiveSync` owns a resolved
  `GroupSyncSettings` per organization plus the deployment org-sync doc.
  Pure and unit-tested with no DB. `sync_user` is re-cut to take
  `&EffectiveSync` for the user's org set instead of reading
  `settings.group_sync`; the callback keeps calling it at Step 8.5 in the
  same place. Static-config deployments produce an `EffectiveSync`
  identical to today — the reconcile `plan()`/`desired_from_claims()`
  engine and its tests do not change semantics.
- **Revisions + audit diff**: every write is `UPDATE ... WHERE
  organization_id = $1 AND kind = $2 AND revision = $expected` (INSERT
  variant for first write); zero rows → 409 conflict carrying the current
  revision (reads return `revision`, and so does every write response).
  Each write records one `write` audit event on resource types
  `idpsync_deployment_settings` / `idpsync_organization_settings`
  (`AuditResourceType::from`, `with_organization`, `with_diff_map` old→new
  per changed field exactly like `sharing_policy/handlers.rs`, plus
  `additional.kind` + `operation` (`replace` | `config` | `mapping`) +
  `revision` + mapping add/remove sets). The audit log is the durable
  revision history; no separate history table.

### 3.2 Operations surface (§2 of the brief)

Routes merged as one `crate::idpsync::routes()` line in
`router.rs::api_router_with_auth`, all under `/api/v1`, `{organization}`
resolved id-or-name:

| Route | Operation |
| --- | --- |
| `GET`/`PATCH /settings/idpsync/organization` | deployment org-sync: read effective (+`revision`, +`source: "runtime"|"static"`) / **full replacement** |
| `PATCH /settings/idpsync/organization/config` | config-only replacement (scalars; mapping preserved) |
| `PATCH /settings/idpsync/organization/mapping` | mapping **diff** (`add`/`remove` of `{given,gets}`) |
| `GET /settings/idpsync/available-fields` | claim-field discovery, all orgs (§3.5) |
| `GET /settings/idpsync/field-values?claim_field=…` | claim-value discovery, all orgs |
| `GET`/`PATCH /organizations/{organization}/settings/idpsync/groups` (+ `/config`, `/mapping`) | org group-sync: read / replace / config-only / mapping diff |
| `GET`/`PATCH /organizations/{organization}/settings/idpsync/roles` (+ `/config`, `/mapping`) | org role-sync: read / replace / config-only / mapping diff |
| `GET /organizations/{organization}/settings/idpsync/available-fields`, `.../field-values?claim_field=…` | org-isolated discovery |

Semantics (deliberately mirroring the reference behavior, implemented on
our types):

- `PATCH` on the collection path replaces the whole document — omitted
  fields reset to defaults (all bodies `deny_unknown_fields`, so "omit"
  means the field is genuinely absent from the doc model, not a typo).
- `/config` preserves the mapping; `/mapping` preserves everything else.
  Mapping diff applies **adds before removes**; an entry appearing in both
  ends up removed; removing a key's last value keeps the key with an empty
  list. Wire mapping is `[{given, gets}]` arrays (stable order, no JSON-map
  ambiguity), canonicalized sorted + deduplicated on store so diffs and
  audit comparisons are deterministic.
- All three operations run read-modify-write inside one transaction with
  the revision CAS (§3.1), so a concurrent write 409s instead of
  silently clobbering, and the audit diff's old side is exactly the
  transaction's read value.
- Write-time validation: field names must be non-empty dotted paths
  acceptable to `claims::claim_path`; mapping entries must parse into the
  existing binding types (reuse their error strings, parameterized by
  route); `role_sync.mapping` role names are org-scope role names resolved
  lazily at sync time (unknown targets keep today's skip-and-audit behavior;
  the reference deliberately does not require targets to exist at write
  time, and our engine's skip list already surfaces typos).
- `enabled=false` for a kind makes that kind desire nothing, matching the
  engine's existing disabled behavior — an operator can turn sync off
  instantly without deleting mappings.

### 3.3 RBAC: dedicated `idpsync_settings` resource, PAT scopes, delegation (§3 of the brief)

- `authorization/model.rs` `resources`: add
  `pub const IDPSYNC_SETTINGS: &str = "idpsync_settings";` with a doc
  comment following the `WORKSPACE_PROXY` shape (site-scoped reads of the
  deployment row; `InOrg`-style checks via
  `Resource::new(IDPSYNC_SETTINGS).in_org(org)` for org rows).
- Handler gate pattern (sharing-policy precedent, narrowed scope names per
  the `deployment:read` precedent): `auth.require_scope("idpsync_settings:read"|"idpsync_settings:update")`
  then `authz.require(Action::Read|Update, resource)`.
- PAT scopes in `authn/store.rs`: `SCOPE_IDPSYNC_SETTINGS_READ =
  "idpsync_settings:read"`, `SCOPE_IDPSYNC_SETTINGS_UPDATE =
  "idpsync_settings:update"`, added to `MINTABLE_SCOPES` (flows into RFC
  9728 discovery) and `scope_pair` → `(idpsync_settings, read|update)`.
  The `authn::scope_contract` test then proves the new `require_scope`
  literals mintable. Because PAT intersection addresses a pinned
  collection check via `Resource::scope_address()` (row id → org id), an
  org-allow-listed PAT can be scoped to specific organizations.
- Custom-role delegability: add `PermissionOption { idpsync_settings,
  actions: &["read","update"] }` to `users/custom_roles/model.rs`
  `PERMISSION_CATALOG` so org admins can mint narrow roles; validation at
  `model.rs:316` then accepts those grants.
- Builtin grants: extend the per-org role seed in
  `users/bootstrap.rs` so `organization-admin` gets
  `(org, allow, idpsync_settings, read|update)`; the site `owner` role
  already passes through its site wildcard. A migration must **not**
  rewrite existing seeded org roles; the bootstrap grant list plus a
  documented re-seed/backfill consideration (same posture as any earlier
  grant addition to builtin roles) — flag to the migration-coordination
  owner in the implementation lane.

Delegation safeguards (each enforced inside the handler, in this order):

1. `idpsync_settings.update` on the right scope (site vs org).
2. **Role-mapping rows are authority-checked per changed row**: every
   `role_sync.mapping` add or remove must also pass
   `Authorizer::require(Action::Update, assign_org_role in org)` —
   replicating the reference's per-change `assign_org_role.update` check
   so an `idpsync_settings.update` delegate can never escalate roles they
   could not grant by hand.
3. Org isolation is structural: the org routes bind the resource to the
   path organization; the engine already only resolves org-scope roles
   inside that org (`resolve_org_role_id` is org-scoped), so a mapping
   cannot reach site roles (the nil-sentinel row is never writable through
   `role_sync`).
4. Enabling `suspend_unassigned` is a deployment-scope update (already
   the strictest gate) and its audit event carries a loud `kind`; boot
   warning for the enabled+suspend combination stays (`log_warnings`),
   extended to fire when a runtime doc turns the pair on.
5. `group_sync.auto_create_missing_groups` flips are audited like any
   other field; group creation during sync still tags rows `source='oidc'`.

### 3.4 Sync-engine integration, HA invalidation, preservation invariants (§4 of the brief)

- **Login path**: the callback builds `EffectiveSync` for the logged-in
  user's organization(s) before Step 8.5 (one indexed read per kind per
  login against `idpsync_settings`, negligible next to the identity
  refresh already in the flow). No settings → static fallback → identical
  behavior to today's suites (`oidc_reconcile_pg`, `oidc`).
- **HA cache invalidation** (optional read-through cache in a later slice,
  designed now so the table shape supports it): reuse the 0039 machinery
  verbatim — statement triggers on `idpsync_settings` bump
  `coordination_state('idpsync_settings')` and `pg_notify
  'libredev_idpsync_settings'`; extend `ha/cache_sync.rs` (or a sibling
  supervisor with the same adopt-on-notify + adopt-on-reconnect + TTL
  backstop shape) to drop a process-local parsed-doc cache at older
  epochs. Correctness never *depends* on the cache: the DB read per login
  is the baseline, and the same `sync_user`-post-commit `invalidate_role_cache()`
  call is preserved because role-mapping outcomes still change
  `role_assignments`. Suspension keeps the exact three-write trail
  (`users.status`, `user_status_changes`, `api_keys.revoked_at`) +
  `revoke_all_for_user`, still never touching site owners, still refusing
  the sign-in.
- **Preserved invariants** (each pinned by a re-run or new test):
  - Joiner/mover/leaver: `plan()`/`desired_from_claims()` semantics are
    untouched; runtime docs feed the same pure functions. The mover rule
    ("leave the scope's synced half") is unchanged, including for
    per-org-resolved docs.
  - Manual grants: revocation still deletes only `source = 'oidc'` rows;
    `'user'`/`'scim'` tags invisible. `PUT .../members/{user}/roles`
    re-materialization continues to shield rows (engine untouched).
  - MFA: sync remains **before** Step 9; no settings operation mints or
    revokes credentials except the established suspension path; a pending
    MFA user still gets only the five-minute cookie handoff after a sync.
  - External-auth: `external_auth` (outbound Git OAuth links) and the
    envelope-encrypted `user_identities.oauth_*` columns are never read or
    written by this surface; suspension revokes sessions/keys, not
    external-auth provider rows (unchanged behavior, pinned by test).
  - SCIM/first-owner: `bootstrap::seed_first_owner_tx` still outranks all
    mappings; provisioning default membership stays tagged `'user'`.

### 3.5 Claim-field/value discovery over stored claims (§5 of the brief)

Distinct surface from the self-service read (§7). Pure SQL over
`user_identities` (`method='oidc'`, `claims` column only):

- `available-fields`: `SELECT DISTINCT jsonb_object_keys(claims)` guarded
  by `jsonb_typeof(claims) <> 'null'`, filtered to the organization's
  members when an org scope is checked (`organization_members` join, any
  `source` tag — discovery follows live membership, mirroring the
  reference's `organization_members` filter); the deployment route drops
  the membership filter. Unknown org → 404 via `resolve_organization`.
- `field-values?claim_field=`: 400 on empty param; string and
  string-array elements only (non-string array elements and object/number
  scalars are filtered out, keeping the response `string[]`); `DISTINCT`;
  same org filter. Hard caps: response capped at a fixed number of
  distinct values (truncated flag in `additional` metadata is *not* wire —
  keep a simple `X-total`-free design: cap silently beyond a documented
  limit, or 413-style validation error — decide at implementation with
  the API-style owner; default proposal: return the cap-sorted prefix and
  a response field `truncated: bool`).
- **Secret-claim redaction** (stricter than the reference):
  1. Only the `claims` jsonb is ever projected — `oauth_access_token`,
     `oauth_refresh_token`, `oauth_expiry`, `id`, `external_id` are not in
     the projection and cannot be reached by `claim_field` (the field is a
     top-level jsonb key, never a column).
  2. A closed denylist of claim names is excluded from both endpoints:
     `sub` stays visible (it is the binding key operators map with), but
     anything shaped like credential material is redacted: exact
     `client_secret`, `access_token`, `refresh_token`, `id_token`,
     `password`, `secret`, plus case-insensitive substring matches on
     those tokens in key names. The list is a `&'static` const in code
     (greppable, unit-tested), not user-configurable.
  3. Value length cap (fixed max bytes per value, e.g. 256) so a claim
     stuffed with binary blobs cannot bloat the response.
- **Strict organization isolation**: the org-scoped routes authorize
  `idpsync_settings.read` **InOrg** and apply the membership filter in
  SQL (bind `organization_id`; whole-statement `&'static str` consts, no
  interpolation — security grep gate). The deployment routes require the
  site-scope read. A user with org-A read + site-read-none sees nothing
  from org B even by guessing field names; this is pinned by a PG test.
- Cap + denylist failures are fail-closed (omit the value), never error
  leakage of the value text in the error message.

### 3.6 Typed Rust methods and Svelte pages (§6 of the brief)

- `libredev-types/src/idpsync.rs`: wire DTOs shared server↔client —
  `OrganizationSyncSettings` (doc + `revision` + `source`),
  `GroupSyncSettings`, `RoleSyncSettings`, request variants
  (`...Replace`, `...ConfigRequest`, `MappingDiffRequest {add, remove}`),
  `ClaimFields`/`ClaimFieldValues` responses (`Vec<String>` + `truncated`).
- `libredev-client/src/idpsync.rs`: one method per route, wiremock-tested
  exactly like `oidc_claims.rs` (exact top-level wire shape, path
  assertions). Names mirror the operation families
  (`idpsync_organization_settings`, `patch_idpsync_organization_mapping`,
  `organization_idpsync_claim_fields`, ...).
- `site/src/lib/api/idpsync.ts` (+ `.test.ts`) hand-maintained type
  mirrors; `site/src/lib/api/queries/idpsync.ts` query/mutation factories
  keyed under `['organizations','idpsync',...]` / `['settings','idpsync']`
  with the organization id embedded (no cross-org cache bleed, the
  organization-sharing keys pattern).
- Pages (new files only; layout tab additions filed as asks to the
  layout owners, as the sharing lane did):
  - `routes/(app)/organizations/settings/idpsync/+page.svelte` — org tabs
    for group sync and role sync: claim-field picker populated from
    `available-fields`, value suggestions from `field-values` while
    composing mappings, mapping table with add/remove, `revision`
    optimistic-concurrency 409 → "settings changed elsewhere, reload"
    flow.
  - `routes/(app)/system/idpsync/+page.svelte` — deployment org-sync card
    with the same editing affordances.
  - Shared subcomponents for the mapping editor and a **diff preview**:
    before any PATCH/`/mapping` send, the page renders the exact resulting
    add/remove set (client-side application of the same adds-then-removes
    rule, unit-tested in the API module) plus the revocation-style warning
    when the change removes role/grant mappings or enables
    `suspend_unassigned` — mirroring the sharing page's confirm-before-
    revoke pattern.
  - States on both pages: loading (`QueryState`), error (`ApiError` copy),
    empty (no stored claims yet → "no fields discovered" `EmptyState`,
    distinct from "sync disabled"), diff-preview (per above), plus a
    "effective vs static" badge on the deployment page when the
    resolution source is `"static"` (operators must see they are editing
    boot-fallback behavior).

### 3.7 Self-service merged-claims read vs administrative discovery — explicit separation

| | Self-service read (active, other lane) | Administrative discovery (this plan) |
| --- | --- | --- |
| Surface | `GET /users/me/oidc-claims` (`oidc/handlers.rs:96`) | `*/settings/idpsync/available-fields`, `*/field-values` |
| Authority | owner of the account (personal scope) | `idpsync_settings.read` (site or org-scoped) |
| Data | the caller's own full merged claims document | aggregate field names / distinct scalar values only — never per-user documents, never token columns |
| Client | `libredev-client/src/oidc_claims.rs` | `libredev-client/src/idpsync.rs` |
| Redaction | none needed (own data) | denylist + caps (§3.5) |

This lane does not modify `personal_oidc_claims`, its handler registration,
or its client method. Both surfaces may be mentioned once in each lane's
report to keep ownership unambiguous.

## 4. Implementation slices (small, independently testable, ordered)

1. **RBAC groundwork** — `resources::IDPSYNC_SETTINGS` const,
   `PERMISSION_CATALOG` entry, `idpsync_settings:read|update` PAT scopes +
   `scope_pair` + `MINTABLE_SCOPES`, bootstrap grant for
   `organization-admin`. Tests: engine unit table, scope-contract,
   custom-role catalog acceptance. No behavior change (nothing requires
   the resource yet).
2. **Settings store + migration** — `0052_idpsync_runtime_settings.sql`
   (claim `0052` via migration-coordination), typed docs + validation
   (pure), store reads/writes with revision CAS, audit-diff helpers.
   Tests: pure validation matrix, mapping-diff (adds-before-removes,
   empty-list retention, both-lists-removed), migration + Down-mirror PG
   test.
3. **Deployment-scope settings API** — `/settings/idpsync/organization` +
   `/config` + `/mapping` with RBAC/PAT gates + audit + revision 409, and
   the effective-resolution module *with static fallback only* (no org
   rows yet). `sync_user` takes `EffectiveSync`; callback wiring. Tests:
   `idpsync_settings_pg` (replace/config/mapping/audit/conflict), re-run
   `oidc_reconcile_pg` unchanged to prove fallback equivalence.
4. **Organization-scope settings API + per-org resolution** —
   groups/roles route families, role-mapping delegation guard
   (`assign_org_role.update` per changed row), per-org override
   resolution. Tests: resolution precedence matrix (pure), delegation
   403/allow matrix, cross-org isolation on every route.
5. **Claim discovery** — `available-fields` / `field-values` at both
   scopes, denylist + caps, whole-statement SQL consts. Tests: seeded
   `user_identities` isolation (org-A vs org-B vs site), non-string
   filtering, redaction of secret-shaped claims, 400/404 paths.
6. **HA invalidation hardening (optional cache)** — triggers +
   `coordination_state('idpsync_settings')` + listener adoption of a
   parsed-doc cache; behavior-preserving only. Tests: epoch bump on write,
   second-listener adoption, stale-epoch no-reset (mirrors the 0039 test
   shapes). Slice 6 can ship last or never without changing correctness.
7. **Client typed methods** — `libredev-types::idpsync` DTOs +
   `libredev-client::idpsync` + wiremock tests. Independent of UI.
8. **Svelte admin pages** — API module + query factories + deployment and
   organization pages with all states + diff preview + layout-tab asks.
   Vitest + `route.test.ts` contract tests; `npm run check`.
9. **Surface promotion ask** — `openapi_inventory` MANIFEST row
   `Mount::Excluded` at landing; ask the OpenAPI-surface owner to promote
   and regenerate `openapi.json` / `types.gen.ts` (never regenerated in
   this lane).

Slices 1→5 are sequentially dependent; 6–8 can parallelize once 3–4 land.
Each slice is a lane-sized review unit with its own `reports/…-lane.md`.

## 5. Migration strategy

- Claim `0052_idpsync_runtime_settings.sql` in
  `reports/migration-coordination.md` (latest observed prefix: `0051`).
  Forward-only DDL with a Down block tested via the manual down/reapply
  pattern (`prebuild_preset_invalidation_migration` style).
- No data backfill: **absence of rows is the compatibility story** — every
  existing deployment keeps the exact static-config behavior until an
  operator writes a row. No renumber risk for other lanes; CHECK
  vocabularies are closed and greppable.
- Trigger addition (slice 6) rides the same migration or a coordinated
  follow-up with the HA lane; epoch row insert must be idempotent like
  0039's `coordination_state` seeds.
- Builtin-role grant extension is bootstrap-only for new orgs; existing
  `organization-admin` rows gain the resource via a documented one-time
  backfill (owned by the RBAC groundwork slice, following whatever
  precedent the custom-roles lane set for grant additions — flagged as a
  coordination ask).

## 6. Offline security/correctness test plan

All tests run without network; PG suites follow the
`TestPg::start_or_skip` convention (skip, never fail, without Docker);
client tests use wiremock; UI tests use vitest. No test enrolls in
generators or regenerates `openapi.json` / `types.gen.ts`.

Security:

- org isolation on every discovery and settings route (forged path org,
  PAT allow-list pinned to another org → 403/404, SQL filter proven);
- delegation: `idpsync_settings.update` without `assign_org_role.update`
  cannot add/remove role mappings (403, store untouched);
- secret redaction: secret-shaped claim names and token columns never
  appear in discovery output even when present in stored claims;
- revision CAS: concurrent writers — exactly one commit, loser 409, audit
  shows only the committed diff;
- write-time fail-closed validation: malformed docs/replacement bodies
  never land in the table; login path with a hand-corrupted unknown-`v`
  row disables the surface + error-logs (injected via test SQL);
- security grep gates: all SQL whole-statement `&'static str` consts with
  `$n` binds (no baseline bumps expected).

Correctness:

- static-fallback equivalence: `oidc_reconcile_pg` passes byte-identical
  behavior with no runtime rows (the strongest regression statement of
  this plan);
- effective resolution matrix (pure): static-only, deployment row,
  per-org overrides, per-org disable, unknown-version docs;
- engine preservation: joiner/mover/leaver diffs, manual-grant
  preservation, suspension owner-exemption and sign-in refusal, MFA
  pending handoff ordering, external-auth rows untouched after suspension
  — re-asserted against runtime-sourced settings, not just static ones;
- mapping-diff semantics incl. empty-list retention and
  both-lists-removed (pure, mirrors the reference contract);
- audit shape: one event per write, correct old/new diff fields, org
  stamped, revision + operation recorded;
- migration: fresh chain, Down/reapply, no row-count surprises;
- HA (slice 6): notify→adopt→cache-drop ordering test.

## 7. Out of scope / asks

- Self-service `GET /users/me/oidc-claims` (other lane; §3.7).
- Regenerating `openapi.json`, `types.gen.ts`, or any generated file
  (promotion ask, slice 9).
- Site-scope (deployment owner) role syncing from claims — org-scope only,
  by design; the nil-sentinel row is unwritable through this surface.
- Multi-provider (per-issuer) settings: today `method='oidc'` is a single
  issuer (`OidcSettings.provider.issuer`); a future second provider would
  add an `issuer` discriminator to the PK — noted, not designed here.
- SCIM-driven settings (`source='scim'` rows) stay independent per the
  reconciliation lane's contract.
- Asks: organizations layout owner (settings tab), system layout owner
  (deployment nav), OpenAPI surface owner (promotion + regen),
  migration-coordination owner (`0052` claim), RBAC owner (builtin-role
  backfill precedent).
