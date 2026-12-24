# Audit-search PAT ceilings: the custom role resolver is gone

## Root cause

`GET /api/v1/audit/logs` gated the coarse scope with
`auth.require_scope("audit_log:read")` and then resolved the caller's
organization visibility with a hand-rolled SQL role query
(`audit/api.rs::database_access`): it walked `role_assignments ⋈ roles ⋈
role_grants` in the handler, decided the site wildcard from
`auth.user.role == Role::Owner`, folded in `owner` / `auditor` /
`organization-auditor` role names and raw grant rows, and returned an
`AuditAccess` — without ever consulting `auth.authorization_scope()`.

The consequence was a PAT ceiling bypass: the deployment-owner bit made the
resolver return `AuditAccess::site_wide` for *any* owner credential that
passed the scope-name gate, so a PAT allow-listed with
`resource:<org-A>` (and even a narrower plain-scope owner PAT) received
`organization_scope = None` and read every organization's rows plus the
organization-less (site-wide) audit trail — exactly the cross-tenant
disclosure the allow-list is supposed to cap. Explicit denies could only
compete inside the hand-rolled voting, never against the credential
ceiling, and the query's grant interpretation drifted from the shared
engine's conventions (known-org asymmetry, deny-before-allow).

## Enforcement model (final state)

`GET /api/v1/audit/logs` now resolves access exclusively through the
request-scoped `Authorizer`, mirroring the connection-log resolver
(`connectionlog/api.rs::resolve_scope`):

- **Bare-site decision.** `Resource::new(resources::AUDIT_LOG)` (no id, no
  organization) is a type-set question whose scope address is `None`; only
  a credential whose derived scope answers "any resource" passes it.
  `Authorizer::from_context` attaches `auth.authorization_scope()` to the
  actor, so the owner/auditor site wildcard is intersected with the
  credential's plain scopes and `resource:<uuid>` allow-list *before*
  `Allow` is returned. An allow-listed (organization-pinned) owner PAT
  fails this question by construction and is never site-wide.
- **Per-organization enumeration.** Otherwise every live organization id
  (`audit/store.rs::organization_ids`, `deleted_at IS NULL`) is asked as
  `Resource::new(AUDIT_LOG).in_org(org)`; the pinned credential's allow-list
  answers exactly for the organization(s) it names, and org-level auditor
  grants fire only with a live membership row (engine semantics, not a
  query convention). The survivors are preserved via
  `AuditAccess::for_organizations(actor_id, organization_ids)`.
- **Explicit denies win.** Denials are decided at the voting level before
  any scope intersection (deny beats allow within the deciding level), so a
  site-level `audit_log/read` deny outranks both the owner wildcard and a
  pinned PAT's allow — bare and every organization decision deny, and the
  handler answers the canonical 403.
- **The allowed set is the query.** `api::list` pushes
  `access.organization_scope()` into `AuditFilters::organization_scope`;
  `store::push_filters` appends `a.organization_id = ANY(...)` to **both**
  the page SELECT and the COUNT projection (the scope is applied with
  `include_cursor == false` on the count, keeping the documented
  pre-cursor total). Site-wide readers pass `None` and see organization-less
  rows; scoped readers never do, because the nil sentinel is not in the set.
  An empty allowed set is the canonical 403 — foreign organizations never
  surface as an empty-list oracle, and narrowing into a foreign or unknown
  organization answers identically with an empty page.

Preserved unchanged: the coarse `audit_log:read` scope gate (runs before
any role evaluation), write/export-time redaction (this is a projection
concern and the search surface never touched it), opaque keyset pagination
and the capped total, `AuditAccess` as the value type (`site_wide`,
`for_organizations`, `organization_scope`, `allows_organization`), and the
recording-side `AuditOrganization` extension.

## Files

Owned and final in the working tree (verified this pass):

- `crates/libredev-server/src/audit/api.rs` — resolver replaced with the
  bare-site plus per-organization `Authorizer` pattern
  (`resolve_access(&Authorizer, Option<&PgPool>)`); handler takes the
  extractor instead of a hand-resolved `Extension<AuditAccess>`; unit
  tests updated for the engine-resolved posture (unrestricted owner PAT
  site-wide; different scope name 403s at the gate; no-database fallback
  403s for members and pinned owners — fail closed).
- `crates/libredev-server/src/audit/context.rs` — `AuditAccess` kept as the
  output type, documented as an engine output, never a hand-rolled query.
- `crates/libredev-server/src/audit/store.rs` — added `organization_ids`
  for the enumeration; the scope filter feeds rows and totals alike.
- `crates/libredev-server/tests/audit_pat_ceiling_pg.rs` — new
  live-PostgreSQL lane tests (below).
- this report.

Not touched (out of this lane's ownership): the connectionlog
implementation (referenced pattern only), the authorization core
(`guard.rs`/`engine.rs`/`resolve.rs`/`model.rs`), OpenAPI surface, Rust
client endpoints, Svelte files, generated files. One residual noted for
the core lane: the module doc at `authorization/resolve.rs:6` still names
the removed `audit::api::database_access` as a conventions consumer.

## Test matrix (`tests/audit_pat_ceiling_pg.rs`, live Postgres)

One fixture seeds org A/org B, memberships, two audit trail organizations'
rows (2 in A, 3 in B) plus one organization-less site row, an org-A
auditor role grant, and a site-scope deny role (nil-sentinel assignment).
Credentials: owner session, owner `libredev:all` PAT, owner PAT pinned to A,
owner PAT pinned to B, denied owner (session + pinned PAT), org auditor
member, scoped member with no role, scope-less PAT.

- `full_scope_owner_credentials_read_site_wide` — unrestricted credentials
  read all six rows including the site-wide row; organization narrowing
  stays exact.
- `pinned_owner_pat_reads_only_its_pinned_organization` — pinned-A reads
  exactly A's rows newest-first, never B, never the site row; pinned-B
  mirrors; foreign vs unknown organization filters answer identically
  empty (no existence oracle).
- `explicit_site_deny_beats_owner_role_and_pinned_allows` — denied owner is
  a 403 under session *and* pinned PAT; unaffected owners still read.
- `organization_auditor_sees_only_its_organization` — org grant widens to
  the whole org trail (including another user's row) but never site-wide.
- `totals_match_walkable_rows_for_every_reader` — reported total equals the
  rows actually walkable via the `limit=1` cursor walk, constant across
  pages, counting only the allowed set for every posture.
- `absent_authority_is_a_403_not_an_empty_page` — role-less scope holder
  and scope-less PAT 403; unauthenticated 401 (route mounted).

Existing companion coverage: the `api.rs` unit tests (in-memory, mounted
route) pin the gate order and the no-database fail-closed fallback;
`audit/pg_tests.rs` pins store-level scope/total/cursor behavior.

## Validation status

**Not validated by this lane.** Per lane restrictions nothing was built,
compiled, or executed: `cargo test -p libredev-server --test
audit_pat_ceiling_pg` (requires Docker/Postgres), the in-crate
`audit::api`/`audit::store` unit tests, and the Clippy/rustfmt gates all
still need to run in CI or a dev shell.
