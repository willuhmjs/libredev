# Available-Owners Template Resolution — Organization Awareness

**Status: READY FOR JOINT SURFACE REVIEW.** Server resolution and client SDK
methods are implemented; focused server/PostgreSQL/client-wire tests are
written but **not executed** (write-only lane). Required validation is listed
at the bottom and must be run by the integrator.

---

## 1. Finding

`GET /api/v1/templates/{template_id}/available-owners` accepts a template
**uuid or name** (`libredev-client/src/endpoints.rs`, exposed publicly as
"id or name"). Template names are unique only per
`(organization_id, lower(name))` (`templates_org_name_active`,
`0001_baseline_core.sql`), so a second organization may own the same name.

Before this change the name branch of `workspaces/store.rs::fetch_template_by_ref`
queried `lower(name) = lower($1)` deployment-wide with `fetch_optional`: no
organization predicate, no ordering, no ambiguity check. A same-named row in
another organization could (a) be picked nondeterministically, yielding the
**wrong organization's owner list** (and driving a delegated create against
it), or (b) be picked first and then answered with a misleading 404 for a
caller who legitimately owns the name in their own organization.

This does **not** challenge `reports/delegated-workspace-create-lane.md`: the
deployment-wide owner-list scope for site owners is intentional and is
preserved verbatim. The defect is solely ambiguous template resolution.

## 2. Design decision (smallest compatible change)

**An optional `organization` query parameter on the existing mounted route**
— no new route path:

```
GET /api/v1/templates/{template_id}/available-owners[?organization=<id|name>]
```

Rationale against an organization-qualified route
(`/organizations/{organization}/templates/.../available-owners`, the shape
Coder uses): a new path needs a new entry in the surface inventory
(`xtask/src/surface.rs`, `xtask/src/document.rs`) which is owned by the
surface lane, and re-registers a `{template_id}`-shaped segment tree. The
query key `organization` is already the codebase convention on mounted
surfaces (`GET /users/{user}/secrets*` via `SecretQuery`,
`GET /templates` via `TemplateListQuery`), and organization values resolve
through the shared `users::store::resolve_organization` (id first, then
case-insensitive name, 404 for unknown) — the same resolver as the
organizations tree. A new optional query key on an existing path is the
narrowest surface delta.

`store.rs::fetch_template_by_ref` is **removed** (its only caller was this
handler). UUID lookups now reuse the existing `store::fetch_template`; two
new store functions back the name paths (§4).

## 3. Resolution and authorization matrix

Gate order stays `token scope read → template resolution → organization
membership (404) → authz.require(Read, USER.in_org(template_org)) (403) →
listing` (deployment-wide for site owners, organization-scoped otherwise —
unchanged).

| `{template}` | `?organization=` | Behavior |
| --- | --- | --- |
| uuid | absent | **Fast path unchanged**: `fetch_template` by id; foreign/deleted/unknown → 404; member gate → 403/404 as before |
| uuid | matching org | Same listing; membership authorized on the named org before the row is read |
| uuid | non-matching org | **404** (answers like a missing template; never a cross-org fallback, even for site owners) |
| name | org (id or name, case-insensitive) | Membership in the named org authorized **before any template fact**; then resolve on `(organization_id, lower(name))`; not found → 404. Never selects a same-named row elsewhere |
| name | absent | Compatibility: fetch **at most 2** candidates *pre-filtered to the caller's disclosure visibility* (site owner: all orgs; member: member orgs). 0 → plain 404 (foreign-only names keep hiding). 1 → serve. 2 → **400 `VALIDATION_FAILED` naming `organization`** — honest refusal, never a guess |
| name (same org duplicate — index-violation only) | org | 409 `CONFLICT` ("address the template by its id"); unreachable while `templates_org_name_active` holds |

Existence hiding: every denial on the qualified and unscoped paths answers
the byte-identical generic 404 envelope, so a foreign organization's
templates, owner lists, and (on name paths) organization/template existence
are indistinguishable from "does not exist". The ambiguity refusal is only
reachable when the caller already passes the membership gate on **two or
more** candidate organizations, so it discloses nothing the caller cannot
already enumerate through their own memberships.

## 4. Exact store queries (for surface/joint review)

`crates/libredev-server/src/workspaces/store.rs`:

- `fetch_template` — untouched; now also the uuid arm of the handler.
- **New** `fetch_template_by_org_and_name(pool, organization_id, name)`:
  `... WHERE organization_id = $1 AND lower(name) = lower($2) AND deleted_at IS NULL LIMIT 2`;
  `[]`→`None`, `[row]`→row, `2`→409 `duplicate_template_in_organization()`
  (defensive: never pick).
- **New** `fetch_visible_templates_by_name(pool, name, caller_id, all_organizations)`:
  `... WHERE lower(t.name) = lower($1) AND t.deleted_at IS NULL AND ($2 OR EXISTS
  (SELECT 1 FROM organization_members om WHERE om.organization_id = t.organization_id
  AND om.user_id = $3)) ORDER BY t.created_at, t.id LIMIT 2`. The `EXISTS`
  predicate is exactly the handler's post-resolution membership gate
  (`store::is_org_member`), so the LIMIT-2 bound is sound: only
  visible-to-caller candidates compete, and a third hidden candidate can
  never flip a serve into a false ambiguity (it was never a candidate) nor a
  hidden row into a wrong 404 (visibility, not count, decides candidacy).
- **Removed** `fetch_template_by_ref` (unsafe name branch).

## 5. Wire/DTO impact — handoffs for surface review

- **No route path, DTO, status-code, or migration changes.** Response body
  `AvailableWorkspaceOwners` is byte-identical.
- New **optional** query parameter `organization` (string, organization id or
  name) on the existing OpenAPI path
  `/templates/{template_id}/available-owners`. Inventory/doc entries that
  need the parameter documented (NOT edited here, per ownership):
  `crates/xtask/src/surface.rs` (route entry at ~line 1643) and
  `crates/xtask/src/document.rs` (ok_schema assertion — passes unchanged
  since the path is unchanged).
- `reports/delegated-workspace-create-lane.md` §1 names
  `fetch_template_by_ref` for `{template_id}` uuid-or-name; that helper is
  replaced by the §3/§4 resolution. That report belongs to the delegated-create
  lane — its owner should refresh the one table cell; no behavior of the
  delegated *create* path changes.
- Site (gate 76, not touched): switch the owner picker to
  `available_workspace_owners_in_organization` once its flow knows the
  organization; unqualified picker calls now honestly 400 on ambiguous names.
- CLI / client `lib.rs` / `workspace_resolution.rs` (gate 75, not touched).

## 6. SDK changes (`libredev-client/src/endpoints.rs`)

- **New** `Client::available_workspace_owners_in_organization(template, organization)`
  → `GET /templates/{template}/available-owners?organization=…` (percent-encoded
  via the shared query serializer; new `AvailableOwnersQuery` struct beside
  `VaultQuery`).
- **Retained** `Client::available_workspace_owners(template)` as the
  compatibility method (sends no `organization` key): succeeds on uuid or on
  a name unique among the caller's visible organizations; surfaces the 400
  `VALIDATION_FAILED` envelope naming `organization` on ambiguous unscoped
  names. Doc comments updated to state the refusal contract.
- `libredev-client/src/lib.rs` and any new `workspace_resolution.rs` were not
  touched (gate 75).

## 7. Tests written (NOT executed — write-only lane)

`crates/libredev-server/tests/available_owners_org_resolution_pg.rs`
(real Postgres, modeled on the delegated-create suite; skips when PG is
unavailable):

1. `organization_qualified_names_pick_the_named_organizations_population` —
   duplicate `dev` in `primary`/`other`; qualified calls return each org's
   own owner population; case-insensitive `DEV?organization=PRIMARY`;
   organization by uuid.
2. `ambiguous_unscoped_names_are_refused_not_guessed` — dual-org member and
   the site owner both get 400 `VALIDATION_FAILED` naming `organization`.
3. `unique_unscoped_names_keep_resolving` — compatibility success for member
   and site owner (deployment-wide list intact).
4. `foreign_same_named_templates_are_never_selected_or_leaked` — single-
   visible-candidate success per side; foreign-only name 404 byte-identical
   to never-existed name; cross-org qualification by an outsider → same 404.
5. `uuid_fast_path_is_unchanged_and_never_falls_back` — uuid 200/404 gates
   unchanged; matching qualification OK; mismatched qualification 404 even
   for the site owner; qualified site listing stays deployment-wide.
6. `ungranted_members_and_unknown_refs_keep_their_answers` — member without
   `user:read` still 403 (unscoped and qualified); unknown uuid and unknown
   organization both plain 404.

`crates/libredev-client/tests/client.rs` (wiremock):

- `available_workspace_owners_in_organization_sends_the_organization_query`
  — `query_param("organization", "acme")` on the existing path.
- `available_workspace_owners_compatibility_omits_the_organization_query`
  — `query_param_is_missing("organization")`.
- `ambiguous_unscoped_owners_surface_the_validation_envelope` — 400 envelope
  decodes to `Error::Api{400}` with `code=VALIDATION_FAILED` and
  `validations[0].field == "organization"`.
- Pre-existing `available_workspace_owners_hits_the_template_route` and the
  delegated-create PG suite must stay green (uuid callers unchanged).

## 8. Required validation (integrator — none executed here)

- `cargo test -p libredev-server --test available_owners_org_resolution_pg`
  and `--test delegated_workspace_create_pg` against real Postgres.
- `cargo test -p libredev-client --test client`
- `cargo check/clippy/fmt` for `libredev-server` and `libredev-client`
  (this lane could not run rustfmt; expect whitespace normalization on the
  new long validation-message lines).
- Surface sync run to fold the new optional `organization` query parameter
  into the inventory/snapshot owned by the surface lane.

## 9. Files changed by this lane

- `crates/libredev-server/src/workspaces/store.rs` (resolution queries)
- `crates/libredev-server/src/workspaces/mod.rs` (handler + query struct + docs)
- `crates/libredev-client/src/endpoints.rs` (SDK method pair + query struct)
- `crates/libredev-server/tests/available_owners_org_resolution_pg.rs` (new)
- `crates/libredev-client/tests/client.rs` (wire contract tests + matcher import)
- `reports/available-owners-organization-resolution.md` (this report)
