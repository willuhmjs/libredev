# Provisioner-job filtering and organization authorization

Fixes two linked defects on the Core provisioner administration surface
(`crates/libredev-server/src/provisioners/jobs.rs`):

1. the `GET /provisioner-jobs` list could not express the filters the queue
   needs — only a single `kind`/`status` scalar, no `ids`, no exact tag
   filtering, no initiator pin; and
2. the explicit `organization_id` precheck carried a deployment-owner early
   return (the old `if authz.is_deployment_owner() { return Ok(()) }` around
   the precheck), so a restricted deployment-owner PAT — empty scope list,
   `read`-only list, or a `resource:<uuid>` allow-list pinned elsewhere —
   sailed through the organization gate exactly where the credential-scope
   ceiling installed by `guard::Authorizer::from_context`
   (`resolved.actor.scope = auth.authorization_scope()`) should have refused
   it. The early return is removed; the funnel is now always
   `authz.require(Action::Read, Resource::new(PROVISIONER_JOB).in_org(org))`
   with the credential scope attached, matching the neighboring daemon
   inventory (PI-02) and the quota lane.

## Owned files

- `crates/libredev-server/src/provisioners/jobs.rs` (module owner)
- `crates/libredev-server/tests/provisioner_jobs_api_pg.rs` (jobs API pg tests)
- `crates/libredev-client/src/endpoints.rs` — the `ProvisionerJobsQuery`
  section and its wire helpers
- `crates/libredev-client/tests/client.rs` — the two `provisioner_jobs_*`
  wiremock tests
- `site/src/lib/api/provisioners.ts`, `site/src/lib/api/queries/provisioners.ts`,
  `site/src/lib/api/provisioners.test.ts`
- this report

Deliberately untouched: `crates/xtask/src/surface.rs` and `openapi.json`
(surface lane), the authorization core (`authorization/`), the provisioner
daemon inventory handler except as a pattern reference, and the active
custom-tag import/dry-run files.

## Filter grammar

`parse_list_query` parses the raw query manually (`url::form_urlencoded`)
because urlencoded-serde cannot express repeated-or-comma multi-values.
Unknown keys stay ignored; every list key accepts both forms and
deduplicates in first-seen order; empty segments read as absent:

| Key | Grammar | Bind |
| --- | --- | --- |
| `kind` | closed set `template_version_import`, `workspace_build`, `template_version_dry_run`; repeated/comma; any-of | `$2::text[] IS NULL OR j.job_type::text = ANY($2)` |
| `status` | closed set `pending`, `running`, `succeeded`, `canceling`, `canceled`, `failed` (`unknown` is a wire-side fallback, not filterable); repeated/comma; any-of | `$3::text[] IS NULL OR j.status::text = ANY($3)` |
| `ids` | repeated/comma UUIDs, capped at 100 | `$7::uuid[] IS NULL OR j.id = ANY($7)` |
| `tags` | repeated/comma `name=value` (values may contain `=`; a repeated name must repeat its value), capped at 100 | `$8::jsonb IS NULL OR j.tags @> $8::jsonb` (exact JSONB containment — superset jobs match, any missing pair excludes) |
| `initiator` | one UUID | `$9::uuid IS NULL OR j.initiator_id = $9` |
| `organization_id` | one UUID | `$1::uuid IS NULL OR j.organization_id = $1` |
| `after` / `limit` | queue cursor / 1..=100 | `j.queue_seq < $4` / `LIMIT $5` |

Malformed values are 400s with a field validation (`ids=nonsense`,
`ids=<uuid>,soon`, `tags=nonsense`, `tags=region=`, `tags==eu`,
`initiator=nonsense`, `status=pending,queued`, `kind=workspace_build,build`,
duplicate scalars, `limit=0/101`, `after=soon`); an empty parameter
(`?status=`) reads as absent.

All of it binds through one static statement (`JOB_SELECT`, shared with the
by-id fetch): every filter is a `$n IS NULL OR` arm, so there is no dynamic
SQL anywhere. Empty multi-value lists bind SQL `NULL` — never an empty
array, whose `ANY('{}')` would silently match nothing (`bound` returns an
owned `Option<Vec<T>>`, the shape sqlx 0.9 encodes as array-or-NULL). The
status column remains the STORED-generated `provisioner_jobs.status` as the
single source of truth.

Keyset stability: the cursor is `queue_seq`, not a position in the filtered
subset. `next_cursor` is the last row *examined*, so RBAC-hidden rows still
consume their keyset slot and a hidden block can never strand a page;
narrowing filters on a follow-up request keeps the open cursor valid (and
widening filters only adds older candidates behind it).

## Authorization posture

- Explicit `organization_id` → `require_job_org_read` runs
  `authz.require(Action::Read, Resource::new(resources::PROVISIONER_JOB)
  .in_org(organization_id))` unconditionally. No owner shortcut exists.
  Because `Resource::scope_address()` resolves to the organization when no
  row id is attached: a `resource:<org>`-pinned credential answers the
  precheck for exactly its pinned org; a `resource:<job>` pin addresses job
  *rows*, not the organization, so the precheck fails closed with a 403
  even when the pinned row itself is visible; a site-level explicit deny
  outranks the injected owner wildcard; and `require` refuses with the
  generic 403 (never an empty page pretending success).
- List rows are gated per row on `read provisioner_job`
  (`Resource::new(PROVISIONER_JOB).with_id(job).in_org(org)`) — a row pin
  makes exactly the pinned row visible; an org pin addresses only the
  precheck, so pinned-org credentials take a 403 *before* the query rather
  than leaking which rows the pin would later hide.
- Detail of an invisible job → 404 (existence is never confirmed across a
  grant boundary); cancel of a visible-but-not-updatable job → 403,
  invisible → 404; terminal/already-canceled → 409. Cross-organization
  isolation holds for both halves: the org filter rides the same statement
  and the per-row decision re-runs per row.

Deployment-owner credential posture (site wildcard ∩ credential scope):

| Owner credential | Unfiltered list | Explicit `?organization_id=` | Cancel |
| --- | --- | --- | --- |
| browser session / `libredev:all` PAT, no allow-list (`scope == None`) | whole queue | any org (200) | allow |
| `read` PAT | whole queue | any org (200) | 403 (action side; row stays pending) |
| `read` + `resource:<orgA>` | empty (rows ask the job-id question) | org A → 200 (empty rows); any other org → 403 | — |
| `read` + `resource:<jobA>` | exactly `jobA` | 403 (a row pin does not address the org) | — |
| `audit_log:read` PAT | empty | 403 | — |
| empty-scope PAT | empty | 403 | — |

## Client and site

- `libredev-client`: `ProvisionerJobsQuery` is now
  `{ kind: Vec<String>, status: Vec<String>, ids: Vec<Id>,
  tags: BTreeMap<String, String>, initiator: Option<Id>, organization_id,
  limit, after }`. Because the shared transport stringifies non-string JSON
  query values, each multi-value field serializes through a
  `serialize_with` helper into one comma-separated wire value — byte-for-
  byte the grammar the server parses (`join_comma`, `join_ids`, `join_tags`);
  empty collections are skipped entirely.
- `site/src/lib/api/provisioners.ts`: `ProvisionerJobsFilter` accepts
  `string | string[]` for `kind`/`status` plus `ids`, `tags`
  (`Record<string, string>`), and `initiator`. `provisionerJobsWireParams`
  is the single normalization point (arrays → one comma-joined value, tag
  map → `name=value` pairs, blanks dropped); `listProvisionerJobs` and the
  TanStack query key both consume it, so request and cache identity cannot
  drift. The administration jobs page (`site/src/routes/(app)/provisioners/
  jobs/+page.svelte`) keeps its single-select kind/status controls — they
  stay valid inputs — and multi-select UI is left as a follow-up.

## Tests written (NOT executed — this lane is edit-only)

`provisioners/jobs.rs` unit tests (no DB):
- `multi_status_and_kind_accept_repeats_and_commas_equivalently` — repeat
  vs comma equivalence, dedup order, empty-as-absent, closed-set 400s.
- `ids_accept_repeats_and_commas_and_reject_malformed_uuids` — UUID pins,
  malformed members, 100-value cap.
- `tags_build_exact_containment_maps` — exact map building, `=`-in-value,
  conflicting duplicates, malformed pairs.
- `scalars_parse_uuids_and_refuse_duplicates`, `defaults_and_unknown_keys_are_ignored`,
  `empty_multi_lists_bind_null_never_empty_arrays`, `limit_bounds_match_the_page_cap`.

`crates/libredev-server/tests/provisioner_jobs_api_pg.rs` (real Postgres,
skip-if-unavailable like the other `_pg` suites):
- `provisioner_job_list_filters_pages_and_respects_grants` — cross-org
  hiding, per-row grant filtering, invisible-row cursor walk terminating,
  explicit-foreign-organization 403s, detail 404-not-403, keyset walk.
- `provisioner_job_cancel_follows_the_cooperative_state_machine` — 404
  invisibility, 403 visible-but-read-only, pending→canceled, claimed→
  canceling, terminal 409.
- `provisioner_job_filters_bind_ids_tags_and_initiators` (new) — multiple
  ids/statuses (both wire forms), exact tag containment incl. superset
  match and missing-pair exclusion, initiator pins composed with
  status/tags, nine malformed 400s, and cursor stability: a cursor opened
  on the unfiltered queue keeps walking correctly once `status=pending`
  narrows the follow-up request.
- `provisioner_job_list_ceilings_follow_the_owner_pat_scope` (new) — the
  full owner-PAT matrix above against `/provisioner-jobs`, including the
  read-PAT cancel 403 leaving the row pending, org-pinned 200/403 split,
  job-pinned exactly-one-row list with fail-closed org precheck 403, and
  restricted/empty PAT empty pages with explicit 403s.

`crates/libredev-client/tests/client.rs`:
- `provisioner_jobs_sends_filters_and_decodes_the_page` — wiremock pins the
  comma-joined wire values (`status=pending,running`, `ids=<a>,<b>`,
  `tags=region=eu,tier=gold`, `initiator=…`).
- `provisioner_jobs_omits_unset_filters` — unset multi-values never appear
  in the query string.

`site/src/lib/api/provisioners.test.ts`:
- `joins multi-value filters into one comma-separated param each`;
- `drops empty arrays, empty tag maps, and blank scalars entirely`;
- retained single-value/cancel/detail/path-pinning tests.

## Stabilizations made in passing (compile-level)

- `bound()` returned `Option<&Vec<T>>`: sqlx 0.9 implements the array
  `Type`/`Encode` pair for owned `Vec` only (verified against
  `sqlx-postgres-0.9.1/src/types/array.rs`), and the reference version also
  held borrows of `query` across its partial moves into later `.bind(..)`
  calls. It now returns an owned `Option<Vec<T>>`.
- `closed_set` discarded a `must_use` `Option` from `clean_filter(..)?`
  (warnings-as-errors bait); the value is now explicitly dropped.
- The module tests referenced `JobStatus::Pending` without importing
  `libredev_types::jobs::JobStatus`.

## Verification — STILL REQUIRED (nothing was executed)

No build, check, clippy, or test command was run for this lane (edit-only
by mandate). Owned Rust files were normalized with the pinned toolchain's
`rustfmt --edition 2024` directly (a formatter, not a compiler):
`provisioners/jobs.rs`, `tests/provisioner_jobs_api_pg.rs`,
`libredev-client/src/endpoints.rs`, `libredev-client/tests/client.rs` all
pass `--check`. Still required before landing:

- `cargo test -p libredev-server --test provisioner_jobs_api_pg` (real
  Postgres) and `cargo test -p libredev-server --test provisioner_routes`.
- `cargo test -p libredev-server --lib provisioners::jobs` (parse units).
- `cargo check -p libredev-server --tests`, `cargo check -p libredev-client --tests`.
- `cargo test -p libredev-client --test client` (wiremock jobs tests).
- `pnpm -C site test -- provisioners` (API filter-shape tests) and
  `svelte-check` for the touched `.ts` files.
- Clippy pass over the owned files.

OpenAPI surface-row handoff (owned by the surface lane, NOT edited here):
the committed `openapi.json` snapshot and `crates/xtask/src/surface.rs`
document `GET /provisioner-jobs` with only `kind`, `status`,
`organization_id`, `limit`, `after`. The surface rows must gain the three
multi-value query parameters — `ids` (`uuid[]`, repeated/comma), `tags`
(`string[]` of `name=value`, JSONB containment), and `initiator` (`uuid`) —
and document `kind`/`status` as repeatable/comma-separated, then
`xtask openapi --write` regenerated (same staging as the provisioner-key
route rows).
