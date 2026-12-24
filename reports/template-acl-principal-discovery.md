# Template ACL principal discovery

Date: 2026-12-23

## Scope and implementation

This lane adds `GET /templates/{template_id}/permissions/principals` —
the scoped eligible-principal enumeration that feeds the template sharing
picker — onto the existing `templates::sharing::routes()` merge
(`templates/handlers.rs:85`), so no router edit was needed. The
surface-owner prediction is met: **genuinely NEW nested op, +1 path /
+1 operation** under `/templates/{template_id}/…`, **zero migrations**
(next free prefix stays **0056**; the chain was not touched).

**Authorization (handler-verified, not assumed).** The mounted guard is
two-stacked exactly like the sharing mutations:

1. `auth.require_scope("template:manage")` — the same token-scope
   ceiling `PUT`/`DELETE /permissions` carry, so a credential that
   cannot manage this row's ACL cannot enumerate the organization
   directory through this surface either; and
2. the existing engine gate `authorize(pool, &auth, &row,
   Action::Update)` — **template `update`, not read and not share** —
   through the same `resolve_with_owner_floor` resolver (creator-owner
   floor + PAT scope intersection). Refactoring the 403-vs-404 decision
   into the pure `existence_gate` preserves the mutation-lane disclosure
   rule verbatim: readable-but-not-an-updater answers 403, an invisible
   template answers 404.

Sharing authority is untouched: `Share` remains outside the grantable
`TEMPLATE_SHARE_ACTIONS` set, the `mutate()` escalation guard and both
mutation handlers are byte-identical, and no code path consults
`Action::Read` on the `user` resource type — this endpoint is
deliberately **not** the general user directory and needs no site-wide
user-read authority (a reader-only caller cannot harvest the directory
here; the unit tests pin that).

**Organization isolation.** The organization is always the template
row's (`fetch_template` row's `organization_id`); the request carries no
organization parameter, so a picker query can never widen past the
template's own tenant, and a foreign template fails the gate before any
directory SQL runs.

**Bounded search + pagination (exact handler names/limits).** Query
params `kind` (`"user"` default | `"group"`, closed vocabulary), `q`
(trimmed, ≤ 64 chars — `TEMPLATE_PRINCIPALS_MAX_SEARCH_LEN`; the bind
is wildcard-escaped and matches username+full name / name+display name
— **never email**), `limit` (integer `1..=50`,
default 20 — `TEMPLATE_PRINCIPALS_{DEFAULT,MAX}_PAGE_SIZE`), `after`
(opaque uuid keyset cursor; rows `id > $cursor ORDER BY id`). Every
rejection is a spec-17 `VALIDATION_FAILED` envelope naming the field.
Pages are `{ items, next_cursor }` (the shared `Page` envelope);
`next_cursor` is the last row's simple-hex id, probed with a
`limit + 1` fetch and absent on the last page.

**Restricted projection (no over-broad leak).** The projection SQL lives
in `backfill/users.rs` (`ELIGIBLE_MEMBERS_SQL` / `ELIGIBLE_GROUPS_SQL`)
as constants DB-free tests assert against. Users: `id, username AS
name, name AS display_name` restricted to `deleted_at IS NULL AND NOT
is_system AND status = 'active'` **with an `organization_members` EXISTS
row for the template's org**. Groups: `id, name, display_name`
restricted to `deleted_at IS NULL AND organization_id = <template org>`.
Email, `last_seen_at`, `avatar_url`, `login_type`, roles, memberships,
quota, and audit columns are never selected, and the search never binds
against them. Every row satisfies `acl::principal_is_eligible` by
construction, so anything the picker shows passes the PUT validator.

**DTOs (standing registration ruling).** New
`libredev-types/src/template_principals.rs` — `EligiblePrincipal`
(`principal_type`/`principal_id`/`name`/`display_name`, mirroring the
`PermissionGrant` vocabulary so a selection feeds straight into a
`PermissionMutation`), `TemplatePrincipalKind` (`wire_enum!` with the
`unknown` fallback), `ListTemplatePrincipals` (client-side param shape
mirroring the server's raw-string validation struct, same idiom as
`PageParams`), and the three bound constants. `lib.rs` gets the
registration-only line, no re-export churn. **OpenAPI handoff (surface
owner):** regenerate to record +1 path / +1 operation plus the new
registered schemas; nothing was regenerated or invented in
`openapi.json` here. The mounted handler's parameter names/limits and
error envelope above are the documentation source of truth.

**Typed Rust client.** `libredev-client/src/template_principals.rs`
(registration-only in `lib.rs`): `Client::list_template_eligible_principals`
plus a `search_template_eligible_users` convenience; unset knobs stay
off the wire; 403/404 decode into `Error::Api` with the lane codes.

**Site consumption.** `api/sharing.ts` adds
`listTemplateEligiblePrincipals` + hand-written
`EligiblePrincipal`/`EligiblePrincipalsPage` types (generated files
untouched); `api/queries/sharing.ts` adds `eligiblePrincipalKeys` +
`eligiblePrincipalsQueryOptions` (first bounded page, `retry: 0`,
enabled-gated). `sharing-panel.svelte` now routes **only the template
lane** through the scoped endpoint: the picker renders loading / error /
empty / row states from that query (rows render handle + display name,
the caller's own user row is skipped, already-granted principals are
flagged), the query is created disabled and only enabled once
`can_manage` is confirmed, and the general organization group list is
disabled on the template lane so the permissions page no longer depends
on directory reads the caller may not hold. The **workspace lane is
unchanged behaviorally**: same `listUsers` server search and
`groupsQueryOptions` client filter (and the non-self-reading `$effect`
comment rule is preserved).

## Files changed

- `crates/libredev-types/src/template_principals.rs` (new)
- `crates/libredev-types/src/lib.rs` (registration only)
- `crates/libredev-server/src/templates/sharing.rs`
- `crates/libredev-server/src/backfill/users.rs`
- `crates/libredev-client/src/template_principals.rs` (new)
- `crates/libredev-client/src/lib.rs` (registration only)
- `site/src/lib/api/sharing.ts`
- `site/src/lib/api/sharing.test.ts`
- `site/src/lib/api/queries/sharing.ts`
- `site/src/lib/components/sharing-panel.svelte`
- `site/src/lib/components/sharing-panel.test.ts` (new)
- `reports/template-acl-principal-discovery.md` (this file)

Not touched: `router.rs`, `acl.rs`, the authorization core, the general
user-directory policy, `openapi.json` / OpenAPI surface files /
`types.gen.ts` (generated), the CLI, migrations, and
`tests/sharing_pg.rs` (not this lane's file — its existing Share-gate
suites are the regression net for the untouched mutations).

## Tests written (not executed)

- **types** (`template_principals.rs` unit tests): the row serializes to
  exactly the four projection keys with named leak-checks (`email`,
  `last_seen_at`, `roles`, `organization_ids`, `status` never appear),
  kind round-trips with the `unknown` fallback, query params omit unset
  fields, page envelope shape.
- **server** (`sharing.rs` unit tests, DB-free): update-vs-read
  authority through `evaluate` (reader denied `Update`, updater allowed);
  creator-owner floor fires only on own rows; org isolation (foreign
  row's `Update` denies even with in-org update authority); restricted
  PAT ceilings (read-only PAT capped below role-permitted update,
  `template:manage`-shaped scope passes, `scope: None` unrestricted);
  `existence_gate` 403-vs-404 table incl. read-uniform 404; escalation
  preservation (`Share` not grantable, full-ACL grantee still denied
  `Share`, read-only ACL row cannot self-upgrade); query defaults
  (user/20/no filter) and bound rejections (`limit` 0/-1/51/100/NaN,
  over-long `q`, unknown `kind`, malformed `after`, blank `q` = no
  filter, escaped pattern).
- **server** (`backfill/users.rs` discovery tests): member SQL is
  active-only, non-system, membership-bound to `$1`, keyset-ordered, and
  names zero sensitive columns; group SQL is live, org-bound,
  keyset-ordered, quota/audit-free; `discovery_pattern` trims, escapes
  `%`/`_`, drops blanks.
- **client** (`template_principals.rs` wiremock): full-param page decodes
  and only set params reach the wire (sorted exact-match), default query
  sends none, user-search helper pins `kind=user`, 403/404 envelopes
  decode to `FORBIDDEN`/`NOT_FOUND` `Error::Api`.
- **site api** (`sharing.test.ts`): default call hits
  `/templates/{id}/permissions/principals` with no query and passes the
  projection through; set params land trimmed, blank `q` stays off the
  wire; 403/404 propagate as `ApiError` with lane codes.
- **site component** (`sharing-panel.test.ts`, SSR render): template lane
  renders projection rows (display name + handle), flags
  already-granted, hides the caller's own row, and enables the picker
  query only for `can_manage`; loading shows the status line; discovery
  failure surfaces the server sentence with `role="alert"`; empty pages
  state emptiness; a read-only viewer sees neither the grant form nor an
  enabled discovery query; the workspace lane never enables the picker
  and keeps the enabled group-list source.

## Validation still required (nothing was run)

No build, compile, test, lint, formatter, or generated-file command was
run (write-only lane). Still required before this can be trusted:

- `cargo test -p libredev-types --lib template_principals`
- `cargo test -p libredev-client --lib template_principals`
- `cargo test -p libredev-server --lib` (sharing discovery +
  backfill projection unit tests)
- `cargo test -p libredev-server --test sharing_pg` (existing Share-gate
  mutation suites must stay green — they cover the handler half these
  unit tests cannot, and this lane adds PG cases to nobody's file)
- `cargo clippy` + `cargo fmt --check` on the three crates
- `pnpm -C site vitest run src/lib/api/sharing.test.ts
  src/lib/components/sharing-panel.test.ts` + `svelte-check` + prettier
- surface-owner OpenAPI regeneration + inventory update recording
  **+1 path / +1 operation** and the new registered schemas (names and
  limits to document are pinned above); a PG-backed HTTP test of the
  mounted route (gate 40's handler-verified gate + org isolation under
  real SQL) is the natural follow-up for whoever owns `sharing_pg.rs`.
