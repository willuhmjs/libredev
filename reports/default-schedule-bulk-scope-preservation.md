# Gate 111 — Default-schedule bulk-scope preservation

## Problem

`PUT /api/v1/users/{user}/workspace-schedule` deserialized its body directly
into `UserDefaultSchedule`, whose bulk fields are `#[serde(default)]`:
`apply_to_existing_workspaces` defaulted to `false` and
`excluded_workspace_ids` to `[]`. The handler then overwrote the whole
`user_configs` row (`key = 'default_workspace_schedule'`) and ran the bulk
pass from that value. The Svelte schedule page submitted only
`autostart_schedule` and `ttl_ms`, so every save from the browser silently
erased a previously saved "apply to my existing workspaces" scope and its
exclusion list — and because the erased document had `apply = false`, the
bulk pass simply stopped running. Any narrower client (CLI, older build,
script) could cause the same silent data loss.

## Server changes

### `crates/libredev-server/src/workspaces/schedule_policy.rs`

- New server-local `UpdateUserDefaultScheduleRequest` (deserialization only,
  like the existing server-local `UserDefaultSchedule`; `libredev-types` and
  the generated OpenAPI types are untouched — the route-contract surface
  registry already declares all four PUT fields optional, so the
  implementation now matches the declared contract).
- House sparse-presence pattern (same as `users/appearance.rs` `present_*`
  helpers and `UpdateSchedulingRequest`): each field is
  `#[serde(default, deserialize_with = ...)]`, so an absent field is `None`
  (preserve) and a present field is `Some(value)` (replace). Explicit JSON
  `null` on the string/boolean/list fields is a body error; only `ttl_ms`
  has a meaningful null (`Some(None)` = clear to template inheritance).
- `excluded_workspace_ids` deserializes as `Option<Vec<String>>` so a
  malformed UUID produces field-level validation errors instead of a generic
  serde rejection.
- `parse_excluded_workspace_ids` reports every malformed id under
  `excluded_workspace_ids` and dedupes valid ids (first occurrence wins).
- `merge_user_default_schedule` is a pure merge: omitted fields preserved
  verbatim, supplied fields replaced.
- Unit tests: absent-vs-explicit-clear deserialization, malformed null/wrong
  types refused, legacy two-field body preserves bulk fields, explicit
  `false`/`[]`/`null` clears honored, per-id malformed reporting and dedupe.

### `crates/libredev-server/src/workspaces/scheduling.rs`

- `put_user_default_schedule` now takes the sparse request. Id syntax is
  parsed **before** the transaction opens. Inside the **same single
  transaction** as before: read stored default → if an exclusion list was
  explicitly supplied, `validate_excluded_workspaces_tx` → merge →
  `normalize_default_schedule` (unchanged) → `put_user_default_schedule_tx`
  (unchanged) → `apply_default_to_existing_tx` (unchanged) → commit; any
  error still rolls back everything, including earlier bulk rows.
- `validate_excluded_workspaces_tx` requires each supplied id to name a
  workspace row owned by the caller (`SELECT id FROM workspaces WHERE id =
  ANY($1) AND owner_id = $2`, matching the `acl.rs` `ANY($1)` binding
  precedent). Unknown or foreign ids become per-id
  `validations[].field = "excluded_workspace_ids"` errors. Soft-deleted rows
  stay acceptable so a deleted excluded workspace never wedges later saves;
  an **omitted** list is never revalidated, so stale stored ids cannot block
  unrelated edits.
- The response is the complete post-merge document — exactly what was
  persisted — so partial clients see what they preserved.
- Unit tests: merge + normalization compose (loose cron normalized while
  bulk fields preserved), malformed exclusion id is a field validation error.

### Semantics (post-change)

| Wire state | autostart_schedule | ttl_ms | apply_to_existing_workspaces | excluded_workspace_ids |
| --- | --- | --- | --- | --- |
| field absent | preserved | preserved | preserved | preserved |
| value present | replaces (empty string clears) | replaces (`0` disables) | replaces (`false` = explicit opt-out) | replaces (`[]` = explicit clear) |
| `null` present | 400 body error | clears to template inheritance | 400 body error | 400 body error |
| malformed id | — | — | — | 400, one `validations` entry per id, before any write |
| unknown/foreign owned id | — | — | — | 400, one `validations` entry per id, transaction rolled back |

The single atomic PUT, the locked-row bulk pass with its ownership
re-check, and the rollback-before-answering shape are unchanged. There is
still exactly one request; no per-workspace fan-out exists anywhere.

## Site changes

### `site/src/lib/api/workspaces.ts`

- New `UpdateUserDefaultScheduleRequest` (all fields optional, merge
  semantics documented) and `updateUserDefaultSchedule` now accepts it; the
  PUT helper remains a single `api()` call.
- `listAllWorkspaces` walks every `GET /workspaces` cursor page (limit 255)
  with a repeated-cursor stop guard, so the exclusion selector sees the
  complete owned set instead of the dashboard's first page.
- `WORKSPACE_ID_PATTERN` + `malformedWorkspaceIds` mirror the server UUID
  rule for pre-submit reporting.

### `site/src/lib/api/queries/workspaces.ts`

- Mutation variable type switched to `UpdateUserDefaultScheduleRequest`
  (mutation key and single-request contract unchanged).
- `allWorkspacesQueryOptions` under `[...workspaceKeys.list(), 'all']`,
  30 s stale time, no polling.

### `site/src/routes/(app)/@me/settings/schedule/+page.svelte` (rewritten)

- Initializes from the **complete** GET document, including
  `apply_to_existing_workspaces ?? false` and `excluded_workspace_ids ?? []`
  (the wire omits false/empty fields), so a saved bulk scope and its
  exclusions survive every later save until the user changes them.
- New accessible "Existing workspaces" fieldset: labeled
  `apply-to-existing` checkbox with `aria-describedby` help, plus a
  per-workspace exclusion checkbox list. Each option shows `@owner` and
  `organization {organization_id}` because owned workspaces can live in
  different organizations; prebuild pool members are excluded from the list
  (outside the server's bulk scope).
- Honest states: `role="status"` loading, `role="alert"` load-failure
  message that promises saved exclusions are kept and still apply, and an
  empty-list message. Saved exclusions the list cannot name (deleted or
  list failure) render in a removable "Excluded but not listed" group —
  never silently dropped from the submitted document.
- Pre-submit validation: malformed ids are refused with the
  `excluded_workspace_ids:` field prefix before the PUT (mirroring the
  server), and an all-excluded bulk scope is refused because it would
  silently apply to nothing.
- Submit sends the complete four-field document through the one existing
  mutation; success copy states whether existing workspaces were updated.
  Quiet-hours behavior preserved.

## Tests added

- `crates/libredev-server/src/workspaces/schedule_policy.rs` — 3 unit tests
  (sparse presence, merge preserve/clear, malformed-id reporting + dedupe).
- `crates/libredev-server/src/workspaces/scheduling.rs` — 2 unit tests
  (merge+normalize composition, field-level validation shape).
- `crates/libredev-server/tests/workspaces_pg.rs` —
  `user_default_schedule_merge_preserves_bulk_scope_and_validates_exclusions`:
  round-trip bulk+exclusion with excluded row skipped and included row
  applied; the exact legacy two-field body preserves scope, exclusion, and
  keeps skipping its row; explicit `ttl_ms: null` preserves everything else;
  malformed and unknown ids answer 400 with
  `validations[0].field == "excluded_workspace_ids"` and write nothing;
  explicit `false` + `[]` clears, then a bulk save with `[]` reaches every
  row.
- `crates/libredev-server/tests/workspace_authz_pg.rs` —
  `bulk_default_schedule_omitted_fields_preserve_scope_for_omitting_clients`
  (owner-session merge through the authorization stack, invalid ids leave
  every row untouched) and a fix to
  `bulk_default_schedule_enforces_pat_resources_atomically`: its third PUT
  previously relied on omission to clear the exclusion (the bug being
  fixed), so it now sends `"excluded_workspace_ids": []` explicitly.
- `site/src/routes/(app)/@me/settings/schedule/route.test.ts` — source
  contracts for initialization, complete-document single PUT (asserts
  exactly two `mutateAsync` calls and **no** `updateWorkspaceScheduling` /
  dormancy / `/scheduling` fan-out), all-page workspace loading, accessible
  controls, loading/error/empty/unavailable states, validation, and honest
  success copy.
- `site/src/lib/api/workspaces.test.ts` — fetch-mock wire tests: complete
  document as exactly one `PUT`; omitted fields absent from the body while
  explicit `false`/`[]`/`null` survive serialization; `listAllWorkspaces`
  follows `next_cursor` with `limit=255`; `malformedWorkspaceIds`.

## Handoff notes

- `libredev-client` still PUTs `types::UserDefaultSchedule`, whose
  `skip_serializing_if` means it can never send explicit `false` or `[]` —
  for that client the bulk fields are now **always preserved** when
  false/empty. Clearing a bulk scope from the SDK needs its own sparse
  request type (follow-up, not this gate).
- A corrupted stored `user_configs` JSON row now fails the PUT (500 from
  `get_user_default_schedule_tx` inside the merge read) instead of being
  silently overwritten by the old replace semantics. That is intentional:
  the merge must not launder unreadable state.
- No OpenAPI surface, `types.gen.ts`, boot.rs, migration, CLI, or
  authorization-core file was touched. `xtask/src/surface.rs` already
  marked all four PUT fields optional, so no surface drift is expected —
  the route-contract review should still confirm.
- Mock contract test `libredev-client/tests/mounted_endpoint_contracts.rs`
  (one request, no fan-out) is unaffected and still passes by construction.

## Required validation (NOT run in this session)

This task was write-only: no compiler, test runner, formatter, or build was
executed. The following remain required:

1. `pnpm --dir site check`, `pnpm --dir site test`, `pnpm --dir site lint`,
   `pnpm --dir site format:check` (Svelte page, API modules, both test
   files).
2. `cargo test -p libredev-server` unit tests for
   `workspaces::schedule_policy` and `workspaces::scheduling`, plus the
   PostgreSQL-gated `workspaces_pg` and `workspace_authz_pg` integration
   tests (they skip without a test database).
3. Route-contract/surface review (`xtask`) to confirm the declared optional
   PUT fields match the new request type with zero registry edits.
