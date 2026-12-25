# Gate 116 — Rust client default-schedule explicit clearing

## Status

Complete as a write-only code/report change; **validation remains required**. No
compiler, test runner, formatter, build, generator, migration, commit, push,
deployment, or live-system access was used. The joint gate-111/116 review stays
open until the focused tests and the gate-111 PostgreSQL/surface reviews execute
green.

## Root cause and design

Gate 111 changed the server PUT to a sparse merge, but the Rust client still
accepted `types::UserDefaultSchedule`. That response DTO deliberately skips
`false` and empty lists, so it could not express an intentional
`apply_to_existing_workspaces: false` or `excluded_workspace_ids: []` clear.
Removing those attributes would instead serialize defaults on unrelated
updates and recreate the silent-clear bug.

This lane adds a separate shared request DTO,
`types::UpdateUserDefaultScheduleRequest`, and leaves the complete
`types::UserDefaultSchedule` response shape unchanged. The client PUT methods
accept either the new sparse request or the legacy complete DTO through the
additive `DefaultSchedulePutRequest` trait. Both methods still make exactly one
`self.put` call; there is no client-side workspace loop or fan-out.

### Exact presence and wire semantics

| Field | Rust value | JSON / server result |
| --- | --- | --- |
| any field | `None` | field absent; stored value preserved |
| `autostart_schedule` | `Some(value)` | string replaces; `Some(String::new())` sends `""` and clears |
| `autostart_schedule` | JSON `null` | body error; it does not decode as absence |
| `ttl_ms` | `Some(Some(n))` | integer replaces the stored TTL (`0` remains a value) |
| `ttl_ms` | `Some(None)` | JSON `null`; clears back to template TTL inheritance |
| `ttl_ms` | JSON wrong type | body error |
| `apply_to_existing_workspaces` | `Some(false)` / `Some(true)` | explicit `false` / `true` replaces the bulk scope |
| `apply_to_existing_workspaces` | JSON `null` | body error |
| `excluded_workspace_ids` | `Some(vec![])` | explicit `[]`; clears all exclusions |
| `excluded_workspace_ids` | `Some(vec![id, ...])` | non-empty UUID list replaces the exclusion list |
| `excluded_workspace_ids` | JSON `null` | body error |

The sparse DTO uses `#[serde(default)]` plus a present-value deserializer for
the string, boolean, and list fields. Thus absent fields become outer `None`,
while a present non-TTL null is rejected rather than collapsing into
preserve. TTL uses the established nested `deserialize_nullable` pattern so
absence, null, and a value remain three distinct states. Every field has
`skip_serializing_if = "Option::is_none"`; only an outer `None` is omitted.
The field names remain exactly `autostart_schedule`, `ttl_ms`,
`apply_to_existing_workspaces`, and `excluded_workspace_ids`.

The shared exclusion field uses `uuid::Uuid`, like the existing Rust response
DTO; its wire representation is the same UUID string array accepted by the
server. The server's raw-body per-id malformed-UUID validation remains
unchanged for non-typed clients.

## Compatibility and migration handoff

- Existing GET readers and existing `UserDefaultSchedule` struct literals are
  unchanged. Ordinary calls to both `put_user_default_schedule` and
  `put_user_workspace_schedule` remain source-compatible because their request
  argument is now generic over the two accepted DTOs.
- The legacy DTO intentionally retains its old serialization: false/empty bulk
  values are omitted. It is therefore **not** an intentional-clear API. Do not
  “fix” callers by removing those skip attributes.
- A caller that intentionally clears bulk state must migrate its request to the
  new DTO. For example:

  ```rust
  let request = types::UpdateUserDefaultScheduleRequest {
      autostart_schedule: Some(String::new()),
      ttl_ms: Some(None),
      apply_to_existing_workspaces: Some(false),
      excluded_workspace_ids: Some(vec![]),
  };
  client.put_user_default_schedule("me", &request).await?;
  ```

  Use `None` for fields that should remain preserved, `Some(Some(ttl))` for a
  numeric TTL, and `Some(vec![workspace_id])` for a non-empty exclusion list.
  There is no automatic conversion from the legacy DTO because its concrete
  `false`/empty values do not record whether the caller meant “omit/preserve”
  or “clear.” `UpdateUserDefaultScheduleRequest::default()` is an empty preserve
  body (`{}`); it is not equivalent to `UserDefaultSchedule::default()`, whose
  legacy serialization still includes the empty autostart string.
- The method becoming generic over an additive public request trait is the only
  API-signature change; callers using normal method-call syntax need no import
  of the trait. The new DTO and trait are additive; no existing response field
  was changed to an `Option`.

## Files changed

- `crates/libredev-types/src/workspaces.rs` — sparse request DTO, presence
  deserialization/serialization attributes, and focused wire tests.
- `crates/libredev-client/src/endpoints.rs` — additive request trait and
  compatibility-aware default-schedule PUT methods/alias.
- `crates/libredev-client/tests/default_schedule_client.rs` — new mock-wire
  tests for exact bodies, legacy call compatibility, explicit clears, and
  request counts/no fan-out.
- `reports/default-schedule-client-explicit-clearing.md` — this handoff.

No server schedule policy/handler, Svelte file, CLI/identity file, installation
file, generated file, OpenAPI surface/inventory, authorization core, boot/config,
migration, or other active-lane file was edited.

## Tests written (not executed)

### `libredev-types`

- `default_schedule_update_presence_and_legacy_wire_shape`: empty document
  omits all fields; the exact legacy two-field body leaves bulk fields absent;
  true/non-empty values and UUID wire strings round-trip.
- `default_schedule_update_explicit_clears_and_null_contract`: `""`, null TTL,
  `false`, and `[]` are all included with exact JSON; null on the other fields
  and a wrong TTL type are rejected; TTL-only null does not emit other fields.

### `libredev-client`

- `sparse_default_schedule_puts_have_exact_bodies_and_no_fanout`: exact empty,
  legacy two-field, explicit-clear, and true/non-empty PUT bodies; post-merge
  response decoding; four calls produce exactly four requests and no
  per-workspace fan-out.
- `legacy_complete_dto_remains_callable_without_serializing_empty_bulk_fields`:
  existing `UserDefaultSchedule` struct-literal call syntax still works and its
  default false/empty bulk fields are omitted in one request.

The actual server sparse-merge clearing behavior is already covered by gate
111's tests, which this ownership lane did not edit or duplicate:
`default_schedule_put_distinguishes_absent_from_explicit_clears`,
`merge_preserves_omitted_bulk_fields_and_applies_explicit_clears`,
`default_schedule_merge_normalizes_cron_and_preserves_bulk_fields`,
`user_default_schedule_merge_preserves_bulk_scope_and_validates_exclusions`,
`bulk_default_schedule_omitted_fields_preserve_scope_for_omitting_clients`, and
the explicit-`[]` step in
`bulk_default_schedule_enforces_pat_resources_atomically`.

## Required later validation and surface handoff

1. Run focused `libredev-types` tests for the two new tests and focused
   `libredev-client --test default_schedule_client` plus the existing
   `mounted_endpoint_contracts` schedule coverage.
2. Run gate 111's server unit tests and PostgreSQL-gated `workspaces_pg` and
   `workspace_authz_pg` scheduling suites with the test database, including the
   legacy preservation and explicit `false`/`[]`/null-TTL merge cases above.
3. Run the `xtask` route-contract review and final handler/registry/drift
   review. The registry already declares all four PUT fields optional. No new
   route or migration is intended, and the existing route schema shape should
   not change; the new shared DTO's optionality/serialization requires this
   final review before joint 111/116 clearance. No OpenAPI or generated files
   were regenerated or edited in this lane.
