# Coder Agents provider pagination and organization resolution (gate 159)

## Status and scope

**WRITE ONLY / VALIDATION-PENDING / NOT CLEARED.** This lane implements only the
Coder Agents AI-provider collection's bounded keyset pagination and canonical
organization-slug resolution. Chat, attachments, runs, MCP, skills, personal
credential behavior, typed SDK/Svelte integration, config/boot/rewrap, and other
Coder Agents slices remain queued.

No cargo/rustc/pnpm commands, tests, builds, compilation, generators,
formatters, migrations, network/live-system access, commits, pushes, deploys, or
OpenAPI/SDK generation were run. Tests below were **written but not run**.
No generated, Cargo, migration, xtask, ledger, `FEATURES_IMPLEMENTED.md`, or
`continue.md` files were edited.

## Exact HTTP contract

`GET /api/v1/coder-agents/v1/ai/providers` now accepts:

| Query field | Contract |
|---|---|
| `organization_id` | Required string. Existing UUID organization IDs remain valid and take precedence. Otherwise, a live canonical `organizations.name` slug is accepted case-insensitively. Slug input is 1–64 ASCII letters, digits, `-`, or `_`; display names are never aliases. |
| `limit` | Optional unsigned integer. Default **50**, minimum **1**, maximum **100**. Zero, values over 100, negative/non-integer values, and unknown query fields receive 400. |
| `cursor` | Optional opaque cursor returned as `next_cursor` by this same collection and organization. Empty, malformed, non-canonical base64url, incorrectly authenticated, unsupported-version, and wrong-organization cursors receive a sanitized 400. |

The response remains `CoderAgentPage<AiProvider>` with `schema_version: 1`;
no shared DTO change was needed.

- `items` contains at most `limit` currently readable providers, ordered by
  **`(created_at ASC, id ASC)`**. The UUID is the deterministic tie-breaker.
- `next_cursor` is a string only when the scan finds another currently readable
  row after the last returned row. It is `null` on the last page and for an
  empty page. Denied rows neither consume page slots nor cause a non-null
  cursor.
- Every request repeats organization resolution, actor/membership resolution,
  PAT/resource-scope intersection, and per-row `read`/`read_secret` projection
  decisions. A cursor is not an authorization grant and is not actor-bound;
  reusing it with a more restricted credential cannot widen visibility.
- Unknown/live-missing UUIDs and slugs, and organizations of which the actor is
  not a member (unless deployment owner), receive the existing non-leaking 404.
  Malformed slugs receive 400. More than one live case-insensitive canonical
  slug match receives **409 Conflict** and never selects a row.
- Provider creation/mutation DTOs still use UUID `organization_id` values.
  Slug support is confined to this collection query; existing provider and
  personal-credential routes were not redesigned.

## Cursor and keyset details

The cursor authenticates a versioned 45-byte payload containing the
organization UUID, exact UTC seconds/nanoseconds, and provider UUID, followed
by a 32-byte HMAC-SHA256 signature. The 77-byte value uses canonical unpadded
base64url. A domain-separated key is derived from the deployment root key.
Keyless ephemeral construction uses a process-stable random key instead.

Consequences of that exact contract:

- Production replicas sharing the deployment root can verify the same cursors.
  Changing the root key invalidates old cursors honestly with 400.
- Keyless ephemeral deployments invalidate outstanding cursors on process
  restart; clients must restart the collection after a cursor 400.
- Cursor decoding is length-bounded and verifies canonical encoding and HMAC
  before accepting the payload. Error responses do not echo cursor material.
- The cursor is a **position**, not a row-existence proof. There is deliberately
  no lookup requiring the position provider still to exist, so soft-deleting
  the row at an issued cursor does not invalidate traversal.
- Store candidate reads are limited to 100 rows by the route and to 1–256 by
  the store port. The route scans bounded batches until it fills the visible
  page and finds one extra readable row, or reaches the end.

For a stable set of live and readable rows, the strict keyset predicate
`(created_at, id) > cursor` prevents duplicates and omissions. Across inserts
and deletes it preserves ordering and traverses rows sorting after the issued
position without repeating earlier rows. This is not a snapshot isolation
promise: deleted rows disappear, authorization is re-evaluated on every page,
and a backdated insert sorting at/before an already-issued cursor is not
retroactively added to that traversal. New rows sorting after the cursor can
appear exactly once. A concurrent delete after a non-null cursor was issued can
naturally make the next page empty; clients must always follow the returned
cursor/null rather than assume a fixed total.

## Files edited

- `crates/libredev-server/src/coder_agents/routes.rs`
  - Added `limit`, string UUID/slug organization resolution, strict cursor
    encoding/decoding, root/ephemeral cursor-key handling, and bounded
    keyset/RBAC scanning with accurate `next_cursor`.
  - Left all other provider and personal-credential handlers unchanged.
- `crates/libredev-server/src/coder_agents/store.rs`
  - Added `ProviderCursor`, the bounded `list_providers_batch` store port, and
    batch-limit validation. The existing `list_providers` port remains for
    current broker/caller behavior.
- `crates/libredev-server/src/coder_agents/postgres.rs`
  - Added runtime-SQL keyset batches using the same `(created_at, id)` order and
    strict row-value predicate; no query macros or schema changes.
- `crates/libredev-server/src/coder_agents/memory.rs`
  - Added matching deterministic in-memory batch behavior.
- `crates/libredev-server/src/coder_agents/mod.rs`
  - Re-exported `ProviderCursor` for the public store port and focused tests.
- `crates/libredev-server/tests/coder_agents_provider_store.rs`
  - Added two focused in-memory keyset tests.
- `crates/libredev-server/tests/coder_agents_provider_pg.rs`
  - Added five fresh-Postgres route/RBAC/cursor/organization tests and small
    page-test helpers; extended the existing full-router test to consume a
    second page through per-request service reconstruction.
- `reports/coder-agents-provider-pagination.md`
  - This contract and handoff record.

## Tests written but NOT run

### In-memory store

- `provider_keyset_batches_cover_first_middle_last_and_empty_pages`
  - First/middle/last/after-last batches, deterministic ordering, empty
    organizations, and store limits 0/257/`usize::MAX`.
- `provider_keyset_position_survives_cursor_row_delete_and_later_insert`
  - Continuation after deleting the cursor row, later insertion, no repeated
    first-page/deleted rows, and no duplicates.

### Fresh-Postgres routes

- `full_server_router_mounts_the_provider_surface` (extended)
  - Issues and consumes a cursor through the production router's per-request
    service construction, then checks the terminal null cursor.
- `provider_route_keyset_pages_have_accurate_cursors_and_stable_tie_order`
  - First/middle/last response pages, equal-timestamp UUID tie ordering,
    accurate terminal null, 0/101/negative/non-integer limits, unknown query
    fields, and the maximum page size.
- `provider_route_rejects_cursor_tampering_and_cross_org_reuse`
  - Malformed/empty/padded/modified cursors, sanitized errors, wrong-organization
    reuse, and membership hiding before cursor validation.
- `provider_route_resolves_uuid_and_canonical_slugs_and_validates_empty_lists`
  - UUID versus slug, case-variant slug, unknown UUID/slug, malformed/long slug,
    display-name non-alias behavior, empty list/null cursor, and ambiguous
    case-variant canonical names. The ambiguity fixture drops the uniqueness
    index only inside its fresh test database to prove fail-closed behavior.
- `provider_route_filters_rbac_and_pat_scope_before_paginating`
  - Empty visible lists despite existing rows, denied rows between readable
    rows, accurate cursors after ACL filtering, and resource-restricted PATs
    reusing a session cursor without gaining visibility.
- `provider_route_cursor_survives_delete_and_insert_without_duplicates`
  - Delete of the cursor row and a later insert between requests, stable
    first/middle/last contents, accurate cursors, and cross-page duplicate
    checks.

## Owed query/response surface-content updates

The existing surface row's UUID-only/cursor-rejected/always-null description is
now stale and must be **replaced**, not preserved as a limitation. The surface
owner still owes the mounted-query/response content for:

1. `organization_id` as UUID-or-canonical-slug string, including case-insensitive
   live-name lookup, malformed 400, unknown/non-member 404, and ambiguous 409.
2. Optional `cursor` as an opaque organization-bound keyset token and optional
   `limit` with default 50/range 1–100.
3. `CoderAgentPage<AiProvider>.items` ordering/visibility and
   `next_cursor` string-versus-null semantics above; it is no longer always
   null and a supplied cursor is no longer rejected merely for being supplied.
4. The exact 400/404/409 validation content and the fact that other provider
   mutation bodies and personal-credential routes are unchanged.

`tests/openapi_inventory.rs`, `xtask/src/surface.rs`, generated OpenAPI,
generated TypeScript, typed clients, and Svelte queries/routes were intentionally
not edited. Consolidated surface generation and SDK/Svelte slices 11/12 remain
for their owners. Clients must treat cursors as opaque, URL-encode them when
needed, stop on null, and restart listing after an invalid/expired-key cursor
400 rather than decoding or constructing positions themselves.

## Required later validation

A validation owner should compile and run at least:

- `cargo test -p libredev-server --test coder_agents_provider_store`
- `cargo test -p libredev-server --test coder_agents_provider_pg` (real fresh
  Postgres through the existing `TestPg` seam)
- `cargo check -p libredev-server --all-targets`
- the repository's formatting/lint checks and focused OpenAPI inventory checks
  after the surface owner classifies the changed query/response contract.

No result is claimed here. In particular, the new SQL row-value keyset predicate,
HMAC cursor code, trait-object changes, and all newly written tests still require
actual compilation and execution before this gate can be cleared.
