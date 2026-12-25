# Gate 148 — value-free build-secret read path

Date: 2026-12-25

Mode: **code/report edits only; tests written but NOT run**

## Implemented contract

### Route and authorization

`crates/libredev-server/src/builds/mod.rs` now mounts:

```text
GET /api/v1/builds/{buildId}/secrets
```

The route has no request body and no query parameters. Success is `200` with a
bare JSON array and `Cache-Control: no-store`.

Before any metadata query or disclosure, the handler/service applies this
sequence:

1. The normal `AuthContext` extractor rejects an anonymous caller with `401`.
2. `authorized_build` requires the existing `read` token scope (otherwise
   `403`), loads the exact build (unknown build: `404`), and enforces the
   parent workspace's existing `Action::Read` RBAC, including ACL, ownership,
   organization, soft-deletion, and credential resource-ceiling checks
   (invisible/foreign workspace: existence-hiding `404`).
3. The service reloads the authoritative parent workspace and requires
   `build.id == buildId`, `build.workspace_id == workspace.id`, and
   `build.organization_id == workspace.organization_id`; a mismatch is `404`.
   It rechecks `Action::Read` on that authoritative row before continuing.
4. Only then does it obtain the booted `SecretsService` (absent service:
   `503`) and construct `SecretAccess` for the authoritative workspace
   organization. `list_workspace_secrets` uses the existing org-joined query,
   whose join also requires the secret row's build/workspace identity to agree.
5. Every returned row is checked again for exact requested-build and parent-
   workspace identity before any DTO is returned; a mismatch is `404`.

A readable build with no metadata rows returns `200 []`. Denials do not fall
back to an empty success and do not include secret names or other row material.

### Value-free DTO

The former server-local `WorkspaceBuildSecretView` is now the shared
`libredev_types::builds::WorkspaceBuildSecretView`, re-exported by
`secrets/build.rs` and by the typed client module. Its complete approved wire
surface is:

- `id`, `workspace_id`, `workspace_build_id`
- `name`, `env_name`, `file_path`, `ephemeral`
- `source`, `cleared`, `created_at`, and optional `cleared_at`

There is deliberately **no** `value`, plaintext, ciphertext,
`encrypted_value`, stored-blob, or `key_version` field. The production read
calls only `SecretsService::list_workspace_secrets` and the existing
`WORKSPACE_METADATA_PROJECTION`; it never calls either value-bearing query and
never decrypts. The existing write, envelope-encryption, carry-forward, and
clearing paths were not changed.

### Typed Rust client

New `crates/libredev-client/src/build_secrets.rs` adds:

```rust
Client::list_build_secrets(build_id: Id)
    -> Result<Vec<WorkspaceBuildSecretView>>
```

It issues exactly `GET /api/v1/builds/{buildId}/secrets` through the shared
client transport and decodes the shared DTO. `lib.rs` registers only this new
module; `endpoints.rs` and all existing write methods are untouched.

## Exact edits

- `crates/libredev-server/src/builds/mod.rs`
  - mounted the documented route and added its no-store handler;
  - added `BuildService::get_build_secrets` with the RBAC/identity sequence
    above;
  - retained the existing parameter keyring wiring and added the booted
    secrets service as a separate read dependency.
- `crates/libredev-server/src/secrets/build.rs`
  - replaced the duplicate server-local wire struct with the shared DTO
    re-export;
  - added the explicit `WorkspaceSecret` metadata-to-wire conversion;
  - added a focused exact-key/round-trip test.
  - no write/encryption function was edited.
- `crates/libredev-types/src/builds.rs`
  - added the shared serializable/deserializable value-free DTO with the same
    fields and optional-`cleared_at` wire behavior as the former server view.
- `crates/libredev-client/src/build_secrets.rs` (new)
  - added the typed metadata-only client method and DTO re-export.
- `crates/libredev-client/src/lib.rs`
  - registered `build_secrets`.
- `crates/libredev-server/tests/build_secrets_read_pg.rs` (new)
  - added focused real-Postgres HTTP coverage (written, not run).
- `crates/libredev-client/tests/build_secrets_contracts.rs` (new)
  - added local-wiremock request/path/DTO coverage (written, not run).
- `reports/build-secret-read-path.md` (new)
  - this handoff.

`secrets/mod.rs` and `secrets/store.rs` required no edits: their existing
value-free service/query infrastructure is reused directly. No generated,
OpenAPI, SDK-generated, xtask, Cargo, migration, ledger, feature-list,
continuation, `builds/project.rs`, workspace listing, or scheduling file was
edited. Pre-existing unrelated worktree changes were left untouched.

## Tests written — NOT executed

1. `secrets/build.rs`
   `build_secret_view_roundtrips_only_the_approved_metadata_fields` pins the
   exact approved key set, rejects the presence of value/ciphertext/key-version
   fields, and round-trips through the shared client DTO.
2. `build_secrets_read_pg.rs`
   `owner_and_acl_reader_receive_only_approved_value_free_metadata` writes a
   secret through the existing API/encryption path, reads the stored ciphertext
   for a canary, and proves both owner and ACL reader receive only exact
   metadata keys; neither plaintext nor ciphertext appears in the response.
3. `build_secrets_read_pg.rs`
   `anonymous_member_outsider_and_out_of_scope_credentials_are_denied` covers
   anonymous `401`, same-organization member `404`, cross-organization `404`,
   missing-read-scope `403`, and an unrelated resource allow-list `404`, with
   metadata/value canary non-disclosure assertions.
4. `build_secrets_read_pg.rs`
   `wrong_workspace_organization_and_unknown_build_hide_while_empty_list_is_success`
   covers wrong workspace/build authorization, wrong organization, unknown
   build, and a valid empty list.
5. `build_secrets_contracts.rs` has three local-wiremock tests covering the
   exact GET path and authorization header, empty-body request, shared-DTO
   decoding (including optional `cleared_at`), empty-array decoding, and the
   absence of value/ciphertext fields in the typed DTO.

No Cargo, rustc, test, build, formatter, generator, migration, network, or live
system command was run for this gate.

## Owed OpenAPI surface row and inventory classification

The source route now exists, but the generated snapshot has intentionally not
been regenerated. The surface owner owes this exact row in
`crates/xtask/src/surface.rs` (not edited here):

```rust
Op {
    method: "get",
    path: "/builds/{buildId}/secrets",
    summary: "Read one build's workspace-secret metadata (same grant as build read; values and ciphertext never returned)",
    public: false,
    req: Req::None,
    ok: Success::json("200", Res::Arr(&Res::Ref("WorkspaceBuildSecretView"))),
    query: &[],
},
```

The expected generated operation id is `getBuildsBuildIdSecrets`. The DTO owner
must also register `crate::builds::WorkspaceBuildSecretView` beside
`WorkspaceSecretInput` in the shared `ApiDoc` component catalog so the response
is an array of `#/components/schemas/WorkspaceBuildSecretView`, not a free-form
object. `crates/libredev-types/src/openapi.rs` was not edited under this gate's
restrictions. The isolated surface delta should be **+1 path, +1 GET operation,
and +1 referenced DTO schema**, with no request body/query and the standard
authenticated error responses.

The existing route-inventory classification already covers this mount and must
remain:

```rust
("builds/mod.rs", "routes_with_log_poll", Mount::Api("/api/v1"))
```

Thus this is **Mount::Api**, not `Mount::Excluded`, and no additional router
MANIFEST row is needed; the new operation still needs the surface row and
snapshot regeneration above or the bidirectional inventory check will correctly
report drift. This route was not added to `secrets/http.rs`, so that router's
classification is unchanged.

No database column or secret-inventory allowlist row was added. The existing
`workspace_secrets.key_version` classification remains `EnvelopeEncrypted`.
Neither that mirror nor the ciphertext contents of `value` are selected or
returned; the existing projection computes only the approved boolean
`value IS NULL` state as `cleared`.

## Validation handoffs (all still owed)

After the write-only restriction is lifted and the surface owner integrates the
row/schema, the validating owner should run at least:

```text
cargo test -p libredev-types
cargo test -p libredev-server --lib build_secret_view_roundtrips_only_the_approved_metadata_fields
cargo test -p libredev-server --test build_secrets_read_pg
cargo test -p libredev-client --test build_secrets_contracts
cargo check -p libredev-types -p libredev-client -p libredev-server --all-targets
cargo fmt --check
cargo clippy -p libredev-types -p libredev-client -p libredev-server --all-targets
```

The OpenAPI owner should then perform the authorized generation and run the
openapi check plus `cargo test -p libredev-server --test openapi_inventory`.
None of those commands was executed here, and no generated file was hand-edited.
