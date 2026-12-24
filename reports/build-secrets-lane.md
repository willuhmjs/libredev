# Workspace build-secrets lane — shared-file touches

Production wiring for build-time workspace secrets (Coder `wsbuilder.persistSecrets`
parity): validated `secrets` inputs on create/build requests, transactional
set/remove/carry-forward inside the build enqueue, superseded-value clearing on
build completion, and (in progress) the value-free `GET /builds/{buildId}/secrets`
read path. The already-landed user-vault CRUD lane (`secrets/http.rs`) is
untouched.

## Files owned by this lane (new)

- `crates/libredev-server/src/secrets/build.rs` — request-input validation
  (`validate_secret_inputs`), the transactional apply
  (`apply_build_secrets_tx`), completion clear
  (`clear_superseded_build_secrets_tx`), and the value-free
  `WorkspaceBuildSecretView`; plus inline unit tests (validation matrix,
  redaction).
- `reports/build-secrets-lane.md` — this report.

## Shared files touched (coordinate before editing)

- `crates/libredev-types/src/builds.rs` — added
  `WorkspaceSecretInput` (write-only `value: Option<String>`,
  `env_name`/`file_path`/`ephemeral`, `<redacted>` Debug) and
  `CreateBuildRequest::secrets: Vec<WorkspaceSecretInput>`
  (`default + skip_serializing_if`; wire stays byte-identical when empty).
- `crates/libredev-types/src/workspaces.rs` —
  `CreateWorkspaceRequest::secrets: Vec<WorkspaceSecretInput>` (same shape,
  applied to the first build).
- `crates/libredev-types/src/openapi.rs` — `WorkspaceSecretInput` registered
  in `ApiDoc` components (required for the new property's `$ref`).
  NOTE for the openapi owner: `cargo run -p xtask -- openapi --check` will
  report the snapshot stale until regeneration, because `CreateBuildRequest`
  / `CreateWorkspaceRequest` gained the `secrets` property and
  `WorkspaceSecretInput` is a new schema. This lane will regenerate ONCE,
  after mounting `GET /builds/{buildId}/secrets` and adding its `surface.rs`
  entry, so there is a single regeneration on top of the vault-lane one
  already in the working tree.
- `crates/libredev-server/src/secrets/mod.rs` — `pub(crate) mod build;` and
  widened `validate_secret_name` / `validate_env_name` / `validate_file_path`
  to `pub(crate)` (behavior unchanged; reused by `secrets/build.rs`).
- `crates/libredev-server/src/builds/enqueue.rs` — `NewBuild` gained two
  fields, applied at one site inside the existing build transaction (after
  the `workspace_builds` insert, before the commit):
  - `secrets: &'a [WorkspaceSecretInput]` — request inputs; sealed + inserted
    transactionally; a rejected input rolls the whole enqueue back.
  - `carry_secrets: bool` — copy the immediately previous build's live
    `request`-source rows (skips ephemeral, requested names, and rows whose
    env/file target is claimed by the request; re-sealed under the new row
    UUID).
- Call sites updated with explicit values (behavior-preserving):
  - `crates/libredev-server/src/builds/mod.rs` — user build:
    `secrets: &request.secrets, carry_secrets: true`.
  - `crates/libredev-server/src/workspaces/mod.rs` — first build:
    `secrets: &request.secrets, carry_secrets: false`; delete/orphan path:
    `secrets: &[], carry_secrets: false`; prebuild claim path forwards
    `secrets: &request.secrets`.
  - `crates/libredev-server/src/scheduler/runner.rs` — automation builds:
    `secrets: &[], carry_secrets: true` (autostart keeps live secrets).
  - `crates/libredev-server/src/prebuilds/store.rs` — pool member build
    (~line 700) and eviction delete (~line 779): `secrets: &[]`,
    `carry_secrets: false` (pool members are system-owned; nothing may carry
    across the ownership boundary). `enqueue_claim_build_tx` gained a
    `secrets` parameter passed through to the claim build with
    `carry_secrets: false`.
  - `crates/libredev-server/src/prebuilds/claim.rs` — `ClaimRequest` gained
    `secrets: &'a [WorkspaceSecretInput]` (+ `<redacted>` Debug) forwarded to
    `enqueue_claim_build_tx`.
  - `crates/libredev-server/src/prebuilds/handlers.rs` — the
    `POST /workspaces/claim-prebuild` endpoint has no secrets field on its
    wire body, so both literals pass the secure empty default:
    `ClaimRequest { secrets: &[], .. }` (~line 481) and the cold-create
    `CreateWorkspaceRequest { secrets: Vec::new(), .. }` (~line 525).
  - `crates/libredev-server/src/builds/project.rs` — on a successful build
    projection only (right before the final commit),
    `clear_superseded_build_secrets_tx` NULLs `value` (+ `cleared_at`) on
    every row of earlier builds of the workspace. Failed projections never
    reach it; the delete branch's `soft_delete_workspace_tx` clear already
    covers delete builds; later builds are never touched.
- Construction sites for the extended request types (all explicit, all
  behavior-preserving):
  - `crates/libredev-types/tests/struct_golden.rs` — both
    `CreateBuildRequest` literals gained `secrets: vec![]`; golden wire
    expectations unchanged (the field is skipped when empty).
  - `crates/libredev-types/tests/credential_redaction.rs` —
    `build_overrides_are_wire_compatible_but_redacted_in_debug` now carries a
    secret input whose VALUE is a redaction marker, and a new
    `secret_input_debug_and_wire_roundtrip_keep_value_write_only` test pins
    the removal/empty-value wire shapes.
  - `crates/libredev-client/tests/client.rs` (two literals),
    `crates/libredev-loadtest/src/driver.rs` (one literal) — `secrets:
    vec![]` / `secrets: Vec::new()`.

## Test status (this pass)

- `cargo test -p libredev-types` — 32 green (struct_golden,
  credential_redaction incl. the new secret-input test, openapi).
- `cargo check -p libredev-types -p libredev-client -p libredev-loadtest
  --all-targets` — clean.
- `cargo check -p libredev-server --all-targets` — this lane's files are
  error-free, but the crate cannot link yet due to OTHER lanes' in-flight
  edits (final state of this pass; every remaining error maps to a lane
  outside this one):
  - `workspaces/external_agent.rs` (8 errors) — external-agents lane, file
    mid-edit.
  - `agents/instance_identity/{certs,der}.rs` (3) — x509-parser API errors.
  - `firewall/mod.rs:25` (E0364) — re-exports `agents::agent_routes`, which
    is now `pub(crate)`; needs the firewall or agents owner (either widen
    `agent_routes` or drop the re-export). No shared types with this lane.
  - `builds/project.rs:1828` (E0063) — the external-agents lane added
    `auth`/`external` to `StateAgent` but left this lane-adjacent test
    literal stale; their one-line fix (`auth: None, external: false`).
  - `realtime/stream.rs:951` (E0063) — `BuildRow` literal missing the new
    `has_external_agent`; same owner.
  The earlier `templates::parameters` E0603 pair in `enqueue.rs` and the
  first firewall visibility errors cleared while this pass was running.
  `tests/prebuilds_pg.rs`, `tests/secrets.rs`, and
  `tests/user_secrets_api.rs` are queued to run as soon as the lib links.

## Coordination asks

- Template Builder owner + build-inputs owner: reconcile
  `templates::parameters` visibility (enqueue.rs:243-244 uses
  `build_parameter_map` + `enforce_build_parameters_tx`).
- External-agents/instance-identity owner: finish the `StateAgent`
  (project.rs ~1829) and `BuildRow` initializer updates for the
  `auth`/`external`/`has_external_agent` fields.
- Firewall owner: the earlier `FirewallRule` visibility errors cleared during
  this pass; no shared types with this lane.
