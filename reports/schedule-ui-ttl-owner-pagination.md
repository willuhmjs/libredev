# Gate 131 — Schedule TTL tri-state, owner scope, and cursor-cycle fixes

## Status

Write-only Svelte/API code, focused tests, and this report are complete;
**validation remains pending**. No cargo/rustc/pnpm command, test, build,
compilation, generator, formatter, migration, network/live-system access,
commit, push, deploy, or OpenAPI-SDK generation was used. Tests below were
written but **not run**. No generated file, Rust/xtask file, package file,
ledger, feature list, continuation file, or other Svelte page was edited.

## Exact code edits

### `site/src/routes/(app)/@me/settings/schedule/+page.svelte`

- Replaced the binary automatic-stop checkbox with an accessible radio
  fieldset containing **Inherit template policy**, **Explicitly disabled**, and
  **Enabled with a duration**. Every radio has a wrapping label and a shared
  group name; the fieldset and duration input reference `autostop-help`.
- Added help explaining that inheritance clears an override but is left
  untouched when unchanged, explicit disable stores zero rather than
  inheriting, and an enabled duration is bounded to one minute through 720
  hours. The duration input is disabled unless the enabled mode is selected.
- Initialization now retains the raw `schedule.ttl_ms` and maps null/omitted to
  `inherit`, zero to `disabled`, and a positive value to `enabled`. It no longer
  collapses null/omitted inheritance into the old binary disabled checkbox.
- Submission still makes one atomic default-schedule PUT and still carries the
  bulk scope and exclusions. TTL now comes from `buildScheduleTtlUpdate`: an
  unchanged value is omitted, an intentional change to inheritance sends
  `ttl_ms: null`, explicit disable sends `0`, and an enabled change sends the
  validated millisecond duration. The raw initial TTL is advanced from the
  saved response so a later unrelated save does not repeat an old clear.
- Existing loading, error, empty, unavailable-exclusion, malformed-id, and
  all-excluded behavior remains intact. The selector now receives an
  owner-scoped query, so its all-excluded calculation is over owned,
  non-prebuild workspaces rather than every readable shared/ACL row.

### `site/src/lib/schedule.ts`

- Added `ScheduleTtlMode` (`inherit` / `disabled` / `enabled`) and
  `autostopModeForTtl` for lossless GET-to-form initialization.
- Changed `scheduleTtlMs` to accept that tri-state mode and return null for
  inheritance, zero for explicit disable, or a validated positive duration.
- Added `buildScheduleTtlUpdate` for the sparse PUT presence contract:

  | Form result compared with initial GET state | Sparse PUT TTL field |
  | --- | --- |
  | unchanged inherit/disabled/enabled value | omitted; preserve |
  | changed to inherit | `ttl_ms: null`; clear to template inheritance |
  | changed to explicitly disabled | `ttl_ms: 0` |
  | changed enabled duration | `ttl_ms: <positive milliseconds>` |

- Kept the existing workspace-level `buildScheduleUpdate` boolean behavior
  intact (enabled uses `ttlHoursToMs`, disabled uses zero), so the untouched
  workspace settings page does not gain or lose inheritance semantics.

### `site/src/lib/api/queries/workspaces.ts`

- `allWorkspacesQueryOptions` now calls
  `listAllWorkspaces({ owner: 'me' })` on every cursor page.
- Added `owner` / `me` to the query key so this owned-only result cannot share
  a cache entry with an unfiltered readable listing.

### `site/src/lib/api/workspaces.ts`

- `listAllWorkspaces` now tracks **all** emitted cursors in a `Set`, not just
  the immediately previous cursor. An immediate repeat or a cycle such as
  A → B → A throws an honest error instead of looping or resolving accumulated
  partial rows as success.
- The repeated-cursor check happens before the repeated page can be returned;
  callers receive no partial array. Normal termination still requires
  `next_cursor: null`, and every request retains the server-bounded `limit=255`.
- Clarified that owned-only callers must pass `owner: 'me'`, because an
  unfiltered readable listing may contain shared/ACL rows.
- Updated the sparse default-schedule PUT comment to match the page's
  changed-only TTL submission. The existing request type already permits
  optional/nullable `ttl_ms`; no generated type was changed.

## Tests written (not executed)

- `site/src/lib/schedule.test.ts`
  - Maps null, omitted, zero, and positive stored TTLs to the correct modes.
  - Checks null/zero/positive wire values and enabled-duration validation.
  - Checks unchanged inherit (both null and omitted), disabled, and enabled
    values are omitted from sparse updates.
  - Checks intentional clears from enabled and disabled send null, while
    disable and duration changes remain zero and positive values respectively.
  - Retains the existing workspace-level boolean helper regression coverage.
- `site/src/routes/(app)/@me/settings/schedule/route.test.ts`
  - Updated the old unscoped no-argument query expectation to the corrected
    `owner: 'me'` call and owner-specific key.
  - Added source contracts for raw-TTL initialization, accessible tri-state
    labels/help, sparse TTL construction, and post-save initial-TTL advancement.
  - Retains single-PUT/no-fan-out, exclusion preservation, accessible states,
    and all-excluded validation checks.
- `site/src/lib/api/workspaces.test.ts`
  - Happy-path regression: two pages return all rows, every request keeps
    `owner=me` and `limit=255`, and the second request carries the first cursor.
  - Immediate-repeat regression: A → A rejects after two requests rather than
    resolving partial rows.
  - Multi-page-cycle regression: A → B → A rejects after three requests rather
    than looping or resolving partial rows.
  - Existing wire coverage already verifies omitted fields stay absent and an
    intentional `ttl_ms: null` survives JSON serialization.
- `site/src/lib/api/queries/workspaces.test.ts`
  - Executes the query factory against a fetch mock and verifies its
    owner-specific key, `owner=me` request parameter, and bounded page size.

## Owed surface/schema drift — recorded, not edited

The surface/schema owner still owes two related corrections; this lane did not
edit Rust, xtask, generated OpenAPI, or generated TypeScript:

1. The **existing PUT row** for `/users/{user}/workspace-schedule` must advertise
   `ttl_ms` as both **optional and nullable**. Omission means preserve, an
   integer (including zero) replaces the override, and explicit null clears to
   template inheritance. A non-nullable PUT schema would reject or misdocument
   the intentional clear now exposed by the Svelte form.
2. `UpdateUserDefaultScheduleRequest` needs careful schema registration. All
   four fields are optional because outer `Option` means absent/preserve, but
   **only `ttl_ms` is nullable** because it alone has the nested
   `Option<Option<_>>` clear representation. `autostart_schedule`,
   `apply_to_existing_workspaces`, and `excluded_workspace_ids` use present-value
   deserializers that reject explicit JSON null; their outer Rust `Option`
   must not cause them to be advertised as nullable. The exclusion list also
   retains its UUID-string wire representation.

## Required later validation

1. Run the four focused Vitest files above, then the site's normal check, full
   test, lint, and format-check commands. None was run here.
2. Exercise the form with keyboard and assistive technology: all three radio
   modes, duration enabling/disabling, intentional null clearing, unchanged
   inheritance on an unrelated save, and loading/error/empty selector states.
3. Verify with shared/ACL-readable fixtures that only `owner=me` rows reach the
   selector and the all-excluded calculation; verify immediate and multi-page
   cursor faults surface the existing list-error state without partial data.
4. Have the surface/schema owner perform the route-contract/OpenAPI review and
   any authorized regeneration for the two owed items above. Gates 111/116's
   Rust and PostgreSQL validation remains with their owning lanes and was not
   run or modified here.
