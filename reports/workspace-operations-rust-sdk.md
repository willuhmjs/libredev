# Workspace operations Rust SDK lane

Scope: typed Rust SDK coverage for the six workspace-operation surfaces the
server lanes mounted directly on the router, outside the frozen OpenAPI
snapshot — build-state read/replace, build/workspace timings, manual
dormancy, workspace row-level ACL, agent listening-port snapshot + SSE watch,
and the authorization check. No CLI, Svelte, server, `endpoints.rs`,
`openapi.rs`/`openapi.json`, OpenAPI inventory, or generated file was
touched.

## Files owned by this lane

- `crates/libredev-types/src/workspace_operations.rs` (new) — the
  LibreDev-specific wire DTOs: `BuildStateView` / `BuildStateSource` /
  `ReplaceBuildStateRequest` (with redacting `Debug`), `BuildTimings` +
  `ProvisionerTiming` / `AgentScriptTiming` / `AgentConnectionTiming`,
  `UpdateWorkspaceDormancyRequest`, `WorkspacePermissionsView` /
  `WorkspacePermissionGrant` / `WorkspacePermissionMutation` +
  `WORKSPACE_SHARE_ACTIONS`, `ListeningPortsReport`, and
  `AuthorizationCheckRequest` / `AuthorizationCheckResponse` /
  `AuthorizationCheckReason`, pinned against the delivered server structs
  (`builds/mod.rs:93-137`, `builds/timings.rs:19-56`,
  `workspaces/dormant.rs:33-38`, `workspaces/sharing.rs:48-69` + `acl.rs`,
  `portforward.rs:393-402`, `authorization/api.rs:36-59`). No Coder
  `buildstate`/`authcheck` envelope substitutes anywhere.
- `crates/libredev-types/src/lib.rs` — minimal registration
  (`pub mod workspace_operations;` + `pub use workspace_operations::*;`).
- `crates/libredev-client/src/workspace_operations.rs` (new) — the typed
  async client methods below, built entirely on the existing transport
  (`send`/`get`/`put`/`post`/`json`), the spec-17 error decoding, the
  workspace-wide `base64 0.23` engine idiom (`base64::engine::general_purpose::STANDARD`,
  matching `libredev-cli/src/state.rs`), and the existing SSE `EventStream`.
- `crates/libredev-client/src/lib.rs` — minimal registration
  (`pub mod workspace_operations;`, in lane-module position; no re-export
  churn).
- `crates/libredev-client/tests/workspace_operations_contracts.rs` (new) —
  wiremock + SSE-stream contract tests (20 tests, listed below).
- This report.

`libredev-types/src/openapi.rs` registration of the new DTOs is deliberately
left to the OpenAPI surface owner, exactly like every prior lane-mounted
route; the DTOs carry `#[cfg_attr(feature = "utoipa", derive(ToSchema))]` so
that registration is a pure addition later.

## Mounted routes and exact client methods

All paths below live under the client's `/api/v1` prefix.

| Mounted route | Rust client method | Result DTO |
| --- | --- | --- |
| `GET /builds/{id}/state` | `build_state(build_id)` | `BuildStateView` |
| `GET /builds/{id}/state` (byte view) | `build_state_bytes(build_id)` | `Vec<u8>` (decoded `state_base64`) |
| `PUT /builds/{id}/state` | `replace_build_state(build_id, &ReplaceBuildStateRequest)` | `BuildStateView` |
| `PUT /builds/{id}/state` (bytes in) | `replace_build_state_bytes(build_id, confirm, reason, Option<&[u8]>)` | `BuildStateView` |
| `GET /builds/{id}/timings` | `build_timings(build_id)` | `BuildTimings` |
| `GET /workspaces/{id}/timings` | `workspace_timings(workspace_id)` | `BuildTimings` |
| `PUT /workspaces/{id}/dormant` | `set_workspace_dormancy(workspace_id, dormant)` | `Option<Workspace>` (`None` on 304) |
| `GET /workspaces/{id}/permissions` | `workspace_permissions(workspace_id)` | `WorkspacePermissionsView` |
| `PUT /workspaces/{id}/permissions` | `set_workspace_permission(workspace_id, &mutation)` | `WorkspacePermissionsView` |
| `DELETE /workspaces/{id}/permissions` (targeted) | `delete_workspace_permission(workspace_id, &mutation)` | `WorkspacePermissionsView` |
| `DELETE /workspaces/{id}/permissions` (whole principal) | `remove_workspace_principal(workspace_id, &mutation)` | `WorkspacePermissionsView` |
| `GET /agents/{agent_id}/listening-ports` | `agent_listening_ports(agent_id)` | `ListeningPortsReport` |
| `GET /agents/{agent_id}/listening-ports/watch` | `watch_agent_listening_ports(agent_id)` | `EventStream` (frames: `ListeningPortsReport` under `LISTENING_PORTS_WATCH_EVENT`) |
| `POST /authorization/check` | `check_authorization(&AuthorizationCheckRequest)` | `AuthorizationCheckResponse` |
| `GET /authorization/check` | `check_authorization_via_get(&AuthorizationCheckRequest)` | `AuthorizationCheckResponse` |

Module-level helpers: `decode_build_state_bytes(&BuildStateView)`,
`user_permission(id, &[&str])`, `group_permission(id, &[&str])`, and
`LISTENING_PORTS_WATCH_EVENT = "listening-ports"` (mirroring
`ports_stream::LISTENING_PORTS_WATCH_EVENT`).

## Contract decisions pinned by the SDK

- **Build state is byte-honest, prioritized with ACL.** Raw bytes ride
  standard base64 so non-UTF-8 payloads round-trip; `build_state_bytes`
  returns them exactly and a base64 defect surfaces as `Error::Decode`,
  never truncated bytes. `replace_build_state_bytes(None)` serializes with
  the `state` key *absent* (reset-to-canonical-empty), never `null`;
  replacement replies decode `source: "replaced"` plus `previous_sha256`.
  The DTO's `Debug` redacts state bytes like the server's does.
- **Dormancy 304 is a success.** The route's `304 Not Modified` (empty body)
  is the contract's "already in that state" no-op; the client maps it to
  `Ok(None)` instead of `Error::Status`. Every other status keeps its
  decoded spec-17 meaning (409 prebuilt, 400 validation, 403 scope).
- **ACL mutations answer the refreshed view.** PUT/DELETE both take the same
  `deny_unknown_fields` document; `remove_workspace_principal` strips
  `actions` entirely (an empty list would be a server 400). Legacy
  `owner`/`*` alias rows decode and are flagged by
  `has_all_actions_alias()` — readable/removable, never writable.
- **Ports are honest by construction.** `collected_at: null` means *no
  data*, not "nothing is listening"; `ports_are_forwardable()` guards the
  `MIN_FORWARDABLE_PORT = 9` floor. The watch decodes full snapshots (the
  server store is latest-state-only, so there is no `last_event_id` to
  resume) and the existing `EventStream` terminal `resync` machinery ends
  the stream on workspace move/revocation — surfaced as
  `StreamItem::Resync`, matching `watch_workspace_events`.
- **Authorization denials are answers, not errors.** `200 { "allow": false,
  "reason": ... }` decodes into `AuthorizationCheckReason` (tolerant enum);
  the GET twin omits an absent `resource_id` from the query entirely.

## Tests written (not executed — this lane is write-only)

- `crates/libredev-types/src/workspace_operations.rs` `#[cfg(test)]` unit
  tests: pinned read/corrupted/replaced/empty shapes with round-trip key
  equality, tolerant enum fallback, `deny_unknown_fields` bodies, Debug
  redaction, pinned timings/permissions/no-data-ports/check envelopes.
- `crates/libredev-client/src/workspace_operations.rs` inline tests:
  base64 byte round-trip including non-UTF-8, empty-state decode, corrupt
  base64 → `Error::Decode`, permission-document shapes.
- `crates/libredev-client/tests/workspace_operations_contracts.rs`
  (wiremock): exact method/path/body/query per route; replaced/reset
  replies; 403/409/404/400 envelopes; dormancy 200-view and 304→`Ok(None)`;
  DELETE-with-body ACL mutations and whole-principal stripping; ports
  reported/stale/no-data shapes; SSE watch heartbeat + two snapshot frames
  + cursor tracking + terminal `resync`; watch pre-frame 403 refusal; GET
  twin with and without `resource_id`.

## Validation still required

The lane ran no build, test, or check command (write-only mandate). The
steward must run at least:

- `cargo test -p libredev-types` (unit tests incl. the new module)
- `cargo test -p libredev-client --lib` (inline base64/document tests)
- `cargo test -p libredev-client --test workspace_operations_contracts`
- `cargo fmt --check` and `cargo clippy -p libredev-client -p libredev-types`
  (files were rustfmt-ed with the pinned 1.100.1 toolchain, not clippy-clean
  verified)
- The OpenAPI surface owner still owes the `openapi.rs`/inventory
  classification for these DTOs; nothing here preempts it.
