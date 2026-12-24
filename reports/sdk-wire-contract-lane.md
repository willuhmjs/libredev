# SDK wire-contract lane — Rust DTO/client alignment + vault batch import

Owns: `libredev-types` shared DTOs, `libredev-client` endpoints, the directly
related server projections (`WorkspaceView` health/sharing), and their tests.
Date: 2026-12-23.

## Contract breaks fixed (all now pinned by tests)

1. **Workspace/build DTOs vs mounted views.** `types::Workspace` now mirrors
   the server `WorkspaceView` exactly (`owner: UserRef`, derived `status`,
   `lock_updates`, caller-specific `can_update`,
   `template_active_version_id`, optional `latest_build`) plus the new
   server-populated `health` (Coder-style rollup over latest-build top-level
   ready/starting agents, sub-agents skipped) and `shared_with`
   (`SharedWorkspaceActor` list resolved from the row's `user_acl`/
   `group_acl`, owner entry dropped, batched name lookup for list pages).
   `types::Build` now mirrors `BuildView` (flat `initiator_id`, embedded
   `BuildJob` = `JobView` subset, `resources: Vec<BuildResource>` decoded
   with live agent fan-out). The old shapes (`owner_name`/`organization_name`
   denormalizations, `initiator`/`workspace_owner` `UserRef`s, full `Job`
   embed, non-optional `latest_build`) could never decode any mounted
   response.
2. **List envelopes vs `Page<T>`.** `GET /organizations`,
   `.../members`, `.../groups` answer `{organizations|members|groups: [...]}`
   unpaginated; workspace builds and vault list answer bare arrays. Client
   now returns `Vec<T>` for `organizations`, `organization_members`,
   `groups`, `workspace_builds`, and `vault_secrets` (cursor params dropped);
   `workspaces()` stays `Page<Workspace>` (that one really is a `Page`).
   `types::OrganizationMember` realigned to the wire row
   (`joined_at`, `roles: Vec<String>`, embedded full `user`),
   `add_organization_member` now decodes the 201 `{user: ...}` body, and
   `GroupMembersRequest` sends `{users: [...]}` (the mounted body name;
   `user_ids` was 400-ing on `deny_unknown_fields`). `types::Group` mirrors
   `GroupResponse` (`members_count`, no embedded members); member lists are
   the separate reads `GET /groups/{id}/members` (new
   `Client::group_members`, and `set_group_members` decodes the returned
   `{users: [...]}`).
3. **Vault organization selection.** All five vault methods take
   `organization: Option<&str>` (`?organization=`, id or exact name; omit
   only when the caller has exactly one active organization). Added
   `Client::vault_capabilities` (`GET /deployment/user-secrets/capabilities`).

## Vault batch import client surface (this follow-up)

Server lane: `reports/user-secrets-batch-lane.md` (implementation untouched
here).

- `libredev-types/src/vault.rs`: `VaultSecretsFileFormat` (`env`|`json`|
  `yaml` wire enum, forward-compatible `Unknown`) and
  `BatchImportVaultSecretsRequest { format, content }` serializing exactly
  the mounted `{format, content}` body; `Debug` redacts `content` (it
  carries plaintext secret values). Both registered as utoipa schemas.
- `libredev-client/src/endpoints.rs`:
  `Client::batch_import_vault_secrets(organization, &request)` →
  `POST /users/me/secrets/batch` with the same optional `?organization=`
  contract as the rest of the vault surface; decodes the 201 bare array of
  value-free `VaultSecret` rows.

## Tests added

- `crates/libredev-types`: golden build JSON rewritten to the mounted
  `BuildView` shape (`response_nullable_fields_are_explicit_null`,
  `build_json`); vault batch request round-trip + wire spelling + Debug
  redaction unit test.
- `crates/libredev-server/src/workspaces/mod.rs`: four `workspace_health`
  unit tests (no build; ready-but-disconnected parent fails, sub-agent does
  not; stopped/off agents stay healthy; hung `starting` agent fails).
- `crates/libredev-server/tests/workspaces_pg.rs`:
  `view_and_list_carry_health_rollup_and_shared_principals` (real Postgres;
  asserts `health` + ordered user-then-group `shared_with` with resolved
  names/roles on both `GET /workspaces/{id}` and the list page).
- `crates/libredev-client/tests/route_contracts.rs`: non-empty decode
  contracts for `workspace`/`workspaces`/`create_workspace`/
  `claim_prebuild` (full `WorkspaceView` incl. health + shared_with),
  `workspace_builds`/`create_build`/`build` (bare array + unprojected
  build), organizations/members/add-member envelopes, group CRUD +
  `group_members`/`set_group_members`, vault CRUD with and without
  `?organization=`, capabilities, and both vault batch-import paths
  (organization-selected env document; inferred-organization JSON document).
  Also replaced the stale `GET /agents/{id}` unsupported-refusal with a
  decode contract for the now-mounted agent detail route (agent-detail lane).

Verified green: `cargo test -p libredev-types --all-features`, `-p
libredev-client` (all targets), `-p libredev-loadtest`; server
`--lib workspaces::`, `--test workspaces_pg/handlers`, `orgs_groups`,
`prebuilds_pg`, `workspace_authz_pg`, `user_secrets_api`, `secrets`,
`user_secrets_batch` (10/10 batch tests still green without touching
`secrets/batch.rs`).

## Consumer impacts (central integration / surface owner, not edited here)

- `openapi.json` snapshot + `types.gen.ts` regeneration now drift by design:
  changed schemas `Workspace`, `Build`, `Group`, `OrganizationMember`,
  `GroupMembersRequest`; new schemas `BuildJob`, `SharedActorType`,
  `SharedWorkspaceActor`, `BatchImportVaultSecretsRequest`,
  `VaultSecretsFileFormat`; dropped `Workspace` fields
  (`organization_name`, `template_display_name`, `template_icon`,
  `latest_app_status`, `allow_renames`, flat owner fields) and `Group`
  fields (`members`, `total_member_count` — use the member-list reads).
- The route inventory (`crates/xtask/src/surface.rs`) still lacks
  `POST /users/{user}/secrets/batch` (and, pre-existing, the agent-detail
  route) — inventory/openapi alignment stays with the surface owner per the
  batch-lane handoff.
- Any Rust/CLI consumer of `types::Group::members` or `types::Build::job`
  full-`Job` fields must move to `group_members()` / `BuildJob`. No in-repo
  Rust consumers remain (the loadtest driver's `latest_build` use is fixed
  for the optional build).

## Remaining mismatches

None known on the fixed surface: every method above now has a test decoding
the exact bytes the mounted handler produces (server pg tests assert the
JSON; client tests decode that same JSON into the shared DTOs). The vault
batch wire matches the SDK exactly, including the optional
`?organization=`; no server-side change was needed.

## Regeneration reconciliation (2026-12-23, supersedes the two sections above)

Central integration has run `openapi --write` and the FE regeneration.
Verified against the actual artifacts (`openapi --check` current at
232 paths / 310 operations / 104 schemas; 4/4 `openapi_inventory` tests
pass; component/TS-export inspection; no generated file touched here):

- **Actual added schemas (9, zero removals):** `BuildJob`,
  `BuildResource`, `CreateProvisionerKey`, `CreatedProvisionerKey`,
  `HealthSettings`, `ProvisionerKey`, `SharedActorType`,
  `SharedWorkspaceActor`, `UpdateTemplateRequest`. Lane-attributable:
  `BuildJob`, `SharedActorType`, `SharedWorkspaceActor`, and
  `BuildResource` (emitted because `Build.resources` references it).
  **Not** emitted: `BatchImportVaultSecretsRequest` and
  `VaultSecretsFileFormat` — the mounted batch row documents its body
  inline (`{format, content}` strings → 201 `Arr(VaultSecret)`), so the
  utoipa registrations stay source-of-truth for the Rust SDK only.
- **Changed existing schemas (owner-reported, spot-verified in the
  artifact):** `AuthMethods`, `Build`, `LoginType`, `Workspace`,
  `WorkspaceHealth` — this lane's contributions are `Workspace`
  (`owner`, `status`, `lock_updates`, `can_update`,
  `template_active_version_id`, optional `latest_build`, `health →
  WorkspaceHealth`, `shared_with → SharedWorkspaceActor[]`; the dropped
  fields listed above are gone), `Build`, and `WorkspaceHealth`
  (`failing_agents: uuid[]`). `AuthMethods`/`LoginType` changes are the
  GitHub-sign-in lane's.
- **`Group`, `OrganizationMember`, `GroupMembersRequest` are NOT
  snapshot components and NOT TS exports** (the org/group rows are
  free-form in the inventory). `types.gen.ts` carries `Group` only via
  the FE compatibility map, in a shape field-for-field matching the
  realigned `types::Group` (`members_count`, no `members`/
  `total_member_count`); `OrganizationMember`/`GroupMembersRequest`
  have no consumer imports. Generated file: 137 unique exports
  (104 snapshot + 31 compat + `JsonValue`/`Page`), 1271 lines, emitted
  by the generator's self-checked pass — no fetch-layer `APITypes`, and
  the stale duplicate `ProvisionerKey` compat entry is gone.
- **Inventory updated since the sections above were written:**
  `POST /users/{user}/secrets/batch` is now a `surface.rs` row (with the
  `organization` query) and `GET /agents/{agent_id}` is in the snapshot;
  the "still lacks" item is closed.
- **Open surface-owner tightening items (no wire break):** the batch
  row types `format` as free `string` although the handler and both SDKs
  accept exactly `env|json|yaml`; and the free-form org-members/group
  rows mean the snapshot will never emit `Group`/`OrganizationMember`
  while the compat map must carry them.

No remaining client/server contract discrepancy is known on this lane's
surface; the earlier "regeneration will drift" expectation is fulfilled
and closed — the snapshot and SDK now match the mounted wire.


## Template SDK wire alignment (2026-12-23 P2 audit)

The template CRUD surface was the same class of break as the
workspace/build DTOs: the shared shapes were Coder-derived and no mounted
response could decode them. Aligned client + shared DTOs to the actual
router (server files untouched); `UpdateTemplateRequest` unchanged — the
mounted `PATCH` handler deserializes that very DTO, so it was already
wire-exact (including its `default_ttl_ms`, kept for the server TTL lane).

### Canonical wire shapes (verified against handler code + pinned by tests)

- `POST /templates` — strict local `CreateTemplateBody`
  (`deny_unknown_fields`): `{name (req), organization_name?, display_name?,
  description?, icon?, provisioner?, max_port_share_level?
  (alias max_port_sharing_level)}`; server defaults `provisioner:
  "terraform"` (validated against `PROVISIONERS = echo|terraform`) and the
  default organization when `organization_name` is absent. The old shared
  request required `organization_id` + `default_ttl_ms` — every client
  create was a `deny_unknown_fields` 400.
- Single reads (`POST` 201, `GET /templates/{id}`, `PATCH`) —
  `templates::store::TemplateRecord`: `{id, organization_id, name,
  display_name, description, icon, provisioner (string),
  active_version_id: uuid|null, created_by (uuid string),
  deprecated_reason (string), allow_renames, max_port_share_level,
  created_at, updated_at}`. No `deprecated_at`/`deprecation_message`
  (deprecation fact is `deprecated_reason`), no structured `created_by`,
  no schedule/quota fields, and `active_version_id` is NULL on a freshly
  created template until a version is promoted.
- `GET /templates` — unpaginated `{items: [TemplateRecord], total}` (never
  a cursor `Page`, never a bare array); only query key is `organization`
  (id or exact name); non-admins without the filter list across their
  member organizations.

### Changes

- `libredev-types/src/templates.rs`: `Template` rewritten to the record
  (optional `active_version_id`, uuid `created_by`, `deprecated_reason`,
  bare-string `provisioner`, `#[serde(default)] max_port_share_level`;
  no required `default_ttl_ms` — the server TTL lane's eventual response
  key decodes as an ignored unknown, covered by a test);
  `CreateTemplateRequest` rewritten to the strict body — all optionals
  `skip_serializing_if` absent, and `default_ttl_ms: Option<i64>` is
  serialized ONLY when supplied (safe before and after the TTL lane:
  deployments without it reject the key, deployments with it accept it);
  new `TemplateList {items, total}` envelope DTO (registered in
  `openapi.rs`; the surface rows stay inline `Res::Obj`, so the snapshot
  is unaffected — template components are pruned by reachability).
- `libredev-client/src/endpoints.rs`: `templates(organization:
  Option<&str>) -> types::TemplateList` (new public
  `TemplateListQuery`, same pattern as `VaultQuery`; cursors dropped —
  the endpoint is unpaginated), `create_template`/`template`/
  `update_template` signatures kept, docs record the record semantics.
- Tests: 4 unit tests in `templates.rs` (record decodes both
  active-version states and `echo`; TTL-rollout extra key + deprecation
  text decode; create serializes the strict body exactly, TTL only when
  set; list envelope incl. the empty case) and 2 wiremock contracts in
  `route_contracts.rs`: full create/nested-TTL/get/list-filtered/
  list-empty/PATCH round trip decoding mounted JSON with exact-body
  matchers, and error-envelope decoding for the real `VALIDATION_FAILED`
  flat envelopes (`organization_name` unknown org; a deployment without
  TTL support rejecting a supplied `default_ttl_ms` by naming the field).
- Green: `libredev-types --all-features` (6 suites), `libredev-client`
  (14+27+18), clippy clean on touched files, `libredev-cli`/
  `libredev-loadtest` check clean (no consumers of the changed
  signatures existed).

### Remaining integration dependencies (not weakened around)

1. **Server TTL lane, in flight.** Current HEAD-of-tree server does not
   compile mid-TTL work: `E0063` missing `default_ttl_ms` initializer at
   `templates/store.rs:694`, `store.rs:2334` (`TemplateRecord`) and
   `handlers.rs:1870` (`NewTemplate`). Until it lands, `create` calls with
   `default_ttl_ms: Some(..)` 400 against live servers (client contract
   test only simulates); `UpdateTemplateRequest.default_ttl_ms` still
   hits the existing "not supported by this deployment" rejection, whose
   envelope the client decodes and tests pin. No client change is needed
   when it lands.
2. **Snapshot/`--check` drift is NOT this lane.** `openapi --check`
   currently fails because a concurrent surface lane is editing
   `surface.rs`/`document.rs` post-regeneration (org/group rows switching
   to `Res::Ref("Group")`/`("OrganizationMember")` +
   `Req::Ref("GroupMembersRequest")`/`("AddOrganizationMember")` — the
   committed snapshot carries no such components yet). This lane changes
   no rendered bytes: template rows document inline bodies/`{items,total}`
   and no template schema is reachable from the snapshot.
3. **Adjacent scope gap flagged, not touched:** `types::TemplateVersion`
   remains Coder-shaped and likewise cannot decode the mounted
   `VersionRecord` (which emits `job_status`/`workspace_count`, no
   embedded `Job`/`created_by`); the version/builder reads are outside
   this audit's create/get/list/update scope and need their own pass.

## Template-version SDK wire alignment (2026-12-23 follow-up lane)

Audited every mounted template-version route (`templates_routes()`,
`lifecycle::routes()`, `control::routes()` — server files untouched) and
aligned the shared version DTOs and client methods to the actual wire.
`Template`/`CreateTemplateRequest`/`TemplateList` from the previous
section unchanged; `UpdateTemplateRequest` untouched.

### Canonical wire shapes (verified against handler code, pinned by tests)

- `GET /templates/{tid}/versions` — `{items: [VersionRecord], total}`
  (unpaginated, newest first; empty template = `{"items": [], "total": 0}`;
  no cursor page, no bare array). Client previously requested
  `Page<TemplateVersion>` with a cursor and could never decode.
- Version records (`POST` 201, flat `GET /versions/{id}`, nested
  `GET /templates/{tid}/versions/{vid}`, archive `PATCH`) —
  `store::VersionRecord` verbatim: `{id, template_id, organization_id,
  name, message, readme, source_file_id: uuid|null, import_job_id,
  archived, job_status (import job status text: pending|running|canceling|
  succeeded|canceled|failed|unknown), workspace_count, created_at,
  updated_at}`. No embedded `Job`, no `created_by`, no `warnings`,
  no `matched_provisioners`, no `archived_at` — the old Coder-shaped DTO
  failed on every mounted response.
- `POST /templates/{tid}/versions` — strict local `CreateVersionBody`
  (`deny_unknown_fields`): `{file_id? | example_id? (exactly one, server-
  validated), name?, message?, variable_values? (BTreeMap, deserialization
  alias `parameter_values`), inherit_variables_from_version_id?}`. The old
  request hard-required `name`+`message`+`file_id` and could not express
  the example path at all.
- `PUT /templates/{tid}/versions/active` — `{version_id}` → 200 the
  updated TEMPLATE record (effect visible as `active_version_id`);
  non-activatable version → 409.
- `PATCH /templates/{tid}/versions/{vid}` — `{archived}` (strict, sole
  mutable field) → 200 the updated version record (client previously
  returned raw JSON).
- `GET /templates/{tid}/versions/{vid}/parameters` — bare
  `[{name, schema}]`, exactly `types::TemplateVersionParameter`; the
  client wrongly declared version parameters unserved (only the FLAT
  `GET /versions/{id}/parameters` is unmounted).
- `GET /versions/{id}/logs?follow=false&after=` — bare `Vec<JobLog>`;
  SSE via `follow=true`. `POST /versions/{id}/cancel` (also PATCH) → 204.
  Both were already correct and stay.

### Changes

- `libredev-types/src/templates.rs`: `TemplateVersion` rewritten to the
  record (`job_status` bare string for forward-compat, `workspace_count`,
  nullable `source_file_id`, required `template_id`); new
  `TemplateVersionList {items, total}`; `CreateTemplateVersionRequest`
  rewritten to the strict import body (all optional, `skip_serializing_if`
  absent, `parameter_values` alias, example/file/inherit fields).
  Registered `TemplateVersionList`; unused `Job`/`MatchedProvisioners`
  imports dropped (`TemplateVersionWarning` enum kept registered —
  still-reachable via `TemplateVersionExternalAuth`-adjacent surface is
  not the case, but removing it would churn the schema registry for no
  gain; it is simply emitted-when-referenced).
- `libredev-client/src/endpoints.rs`: `template_versions(template_id) ->
  TemplateVersionList` (cursor param dropped); `create_template_version`
  docs/behavior now match; `template_version` (flat) unchanged in shape;
  NEW `template_version_on_template` (nested GET) and
  `activate_template_version` (PUT, decodes the replied Template record);
  `set_template_version_archived` returns the typed
  `types::TemplateVersion` (was raw `Value`); `template_version_parameters`
  converted from a stale `Unsupported` stub to the real nested route
  (`(template_id, version_id) -> Vec<TemplateVersionParameter>`);
  `update_template_version` stays `Unsupported` (flat PATCH genuinely
  unmounted) with corrected reason text.
- Tests: 3 unit tests in `templates.rs` (record decode incl. null source
  + running import; list envelope incl. empty; strict import-body
  serialization incl. example path, variable values, and the
  `parameter_values` alias); 2 wiremock contracts in
  `route_contracts.rs` (list full+empty, both GETs, file and example
  imports with exact bodies, activation replying the Template record,
  nested parameters, log page, 204 cancel; error contract for the
  file_id/example_id either-or 400 and the 409 not-activatable envelope);
  the existing `set_template_version_archived` client test now decodes a
  full record; removed the stale `GET /versions/{id}/parameters`
  unsupported assertion.
- Green: `libredev-types --all-features` (23 unit + all integration),
  `libredev-client` (14/27/20), clippy clean on touched files.
  Router-backed corroboration (server compiles again — TTL lane landed):
  `templates_control_pg` 6/6, `templates_version_resources_pg` 13/13,
  `templates_files` pass, exercising the same `VersionRecord` JSON the
  client tests decode.

### TTL lane integration status (updates the previous section)

The concurrent server TTL work LANDED mid-session: the server compiles,
`CreateTemplateBody`/`TemplatePatch` accept optional `default_ttl_ms`
(negative rejected), PATCH applies it, and `TemplateRecord` now serializes
`default_ttl_ms` (non-null integer, always). The client contract holds in
both directions: create/PATCH serialize the key only when supplied, and
`types::Template` decodes the row with or without the key (unit + wiremock
fixtures now include it). No shared DTO change was made for the response
key — exposing it as `Template.default_ttl_ms: Option<i64>` (tolerant
read) is a one-line follow-up pending the surface owner updating the
template rows, so it stays outside this lane's mandate.

### Handoffs / remaining mismatches

- **Server TTL lane's own test fails, unrelated to this lane:**
  `templates_lifecycle_pg::default_ttl_create_patch_validation_audit_and_build_inheritance`
  gets `404 NOT_FOUND` (expected 201) from `POST /api/v1/workspaces` at
  its workspace-inheritance step (`templates_lifecycle_pg.rs:1751`).
  Template-side create/PATCH TTL and the audit assertions pass before it;
  the failing step is in the workspace-creation surface this lane is
  forbidden to touch. Reported for the TTL/workspace lanes.
- **Surface owner:** `TemplateVersion`, `CreateTemplateVersionRequest`,
  `TemplateVersionList` (and `TemplateList`) are registered utoipa names
  now matching the wire exactly; no surface row references them and the
  snapshot carries no such components (rows document inline objects), so
  this lane rendered zero snapshot drift — switching the version rows to
  `Res::Ref`/`Req::Ref` is now safe and available. The template rows
  should also gain the `default_ttl_ms` response key.
- **Flagged, not implemented (no invented methods):** mounted
  `GET /templates/{tid}/versions/{vid}/source` (server-local
  `SourceResponse`) and version import resources
  (`GET [/templates/{tid}]/versions/{vid}/resources` → shared
  `Vec<types::Resource>`) have no client methods; classic variables stay
  raw `Vec<Value>` (server-local `VariableResponse` has no shared DTO).
  None decode-breaks exist in what the client DOES expose.

## Remaining template/file SDK surface (2026-12-23 closing lane)

Closed the three evidenced gaps from the version lane. All previously
aligned shapes (Template CRUD + list envelope, TemplateVersion records +
list, create bodies, activation/archive/parameters/logs/cancel) are
preserved unchanged; `UpdateTemplateRequest` untouched. Server files and
generated artifacts untouched.

### 1. `Template.default_ttl_ms` (TTL lane landed — type verified)

Server fact: `TemplateRecord.default_ttl_ms: i64` — **always emitted,
never null** (schema default when a create omitted it; `0` is a real wire
value meaning "autostop disabled"). Shared DTO gained
`default_ttl_ms: Option<i64>` with `#[serde(default,
skip_serializing_if = "Option::is_none")]`: `Some` on current deployments,
`None` strictly means a pre-TTL deployment row (never conflated with
`Some(0)`), and round trips re-serialize exactly the key set the source
had. Create/PATCH still serialize the key only when supplied (unchanged).
Pinned by 2 types unit tests (present/absent/zero decode + serialize
round trip) and the client contract fixture (record now carries
`default_ttl_ms: 86_400_000`, asserted decoded).

### 2. Newly implemented mounted file/version routes

- **`POST /files`** — multipart field `file` (64 MiB server limit);
  `upload_template_file(content_type, bytes) ->
  types::TemplateFileUpload {id, hash}`. First insert 201, identical byte
  re-upload 200 — both bodies decode to the same receipt (Coder SDK's
  `Upload` parity; this server wants multipart, not Coder v2's raw body).
  Multipart envelope is hand-built (workspace reqwest lacks the
  `multipart` feature — no dependency changes): fixed boundary, part
  `Content-Type` from the caller with CR/LF stripped, omitted when empty
  so the server's octet-stream default applies.
- **`GET /files/{file_id}`** — authorized raw download:
  `download_file(id) -> DownloadedFile {content_type, bytes}` (client
  struct, exact bytes verbatim, stored mimetype replayed; absent header
  falls back to `application/octet-stream`). Authz posture documented:
  `read` scope + creator-or-template-updater, unknown and unauthorized
  ids uniformly 404 before any byte load. `?format=` conversion is
  rejected server-side (400) for any non-empty value, so no format
  parameter is offered. Transport additions in
  `libredev-client/src/lib.rs` (crate-internal): `get_bytes`, `post_raw`,
  and a shared `finalize` so raw/multipart bodies decode the same
  `Error::Api`/`Error::Status` values as JSON calls (existing JSON path
  refactored onto `finalize`; behavior pinned by the existing suites).
- **`GET /templates/{tid}/versions/{vid}/source`** —
  `template_version_source -> types::TemplateVersionSource {version_id,
  source_file_id, files:[{path, content}]}` (+
  `TemplateVersionSourceFile`). Wire has no binary case (non-text files,
  duplicate paths, corrupt archive are server 409s; legacy rows without a
  stored source are 404); management access required; flat
  `/versions/{id}/source` is NOT mounted and was not invented.
- **`GET /versions/{vid}/resources` + nested form** —
  `template_version_resources` / `template_version_resources_on_template`
  `-> Vec<types::Resource>` (existing shared DTO, re-exported at root;
  import-declared rows, masked sensitive declarations, empty list when
  none declared, 403 on token-scope denial, 404 on nested template
  mismatch).
- **Classic variables** — `template_version_variables` upgraded from raw
  `Vec<Value>` to `Vec<types::TemplateVariable>` (server
  `VariableResponse` verbatim: `type` wire key via rename, values arrive
  pre-redacted as `*redacted*`, `has_value` distinguishes hidden from
  empty; 409 until the import finishes; nested path only — the flat path
  remains unmounted and undocumented as available).

### 3. Tests

4 types unit tests (upload receipt; redacted variable rows incl. the
`type` rename; source incl. empty files; TTL present/absent/zero +
round-trip) and 2 wiremock contracts: happy path asserting the exact
multipart content-type/field-name on the wire, 201+200 receipts,
non-UTF-8 binary download verbatim, source, flat-empty and nested-one
resource lists, variable rows; error path asserting the `file`-field 400,
the uniform 404 (unknown file), the 409 import-not-finished, the legacy
source 404, and the 403 token-scope envelope. Also added the TTL decode
assertion to the template CRUD contract. Green: `libredev-types
--all-features` (6 suites, 27 unit tests), `libredev-client`
(14/27/22), clippy clean on all touched files, `libredev-cli`/
`libredev-loadtest` check clean (no consumers of the changed
`template_version_variables` return type existed).

### Handoffs / intentionally unsupported

- **Surface owner:** newly registered utoipa names `TemplateVariable`,
  `TemplateVersionSource`, `TemplateVersionSourceFile`,
  `TemplateFileUpload` (+ `Template.default_ttl_ms` property) match the
  wire exactly; none is referenced by any surface row and none exists in
  the committed snapshot, so this lane renders **zero** snapshot drift
  (`openapi --check` continues to fail only on the concurrent
  org/group-ref surface edits, unchanged by this lane). `Resource` rows
  can now back the two resources routes via `Res::Arr(&Res::Ref(
  "Resource"))`.
- **Intentionally not implemented (documented, no silent gaps):** the
  flat `/versions/{id}/{parameters,variables,source}` paths are
  unmounted (nested forms only); version **dry-run** routes
  (`POST /versions/{id}/dry-run` + job reads/matched-provisioners) and
  **template examples** routes (`GET /templates/examples[/…]` incl.
  archive bytes) are mounted but outside this lane's evidenced scope —
  they are separable features needing their own contract pass, not
  decode-breaks in anything the client currently exposes.
  `update_template_version` remains a correct `Unsupported` refusal
  (`PATCH /versions/{id}` genuinely unmounted).

## Template dry-run and example SDK wire alignment (2026-12-23)

Audited the actual `templates_routes()` and `control::routes()` mounts and their
handlers. This closes the remaining dry-run/example gap without changing any
previously aligned Template, TemplateVersion, file, source, resource, variable,
or raw-body transport contract. Server code, generated OpenAPI/TypeScript
artifacts, route inventory, migrations, and authorization files were untouched.

### Every mounted route now has a typed client method

| Mounted route | Client method and decoded result |
| --- | --- |
| `POST /versions/{version_id}/dry-run` | `create_template_dry_run` → `TemplateDryRunJob` (`201`) |
| `GET /versions/{version_id}/dry-run/{job_id}` | `template_dry_run` → `TemplateDryRunJob` |
| `GET /versions/{version_id}/dry-run/{job_id}/logs?follow=false&after=` | `template_dry_run_logs` → `Vec<JobLog>` |
| `GET /versions/{version_id}/dry-run/{job_id}/logs` (default SSE; `Last-Event-ID` resume) | `watch_template_dry_run_logs` → existing `EventStream` |
| `POST /versions/{version_id}/dry-run/{job_id}/cancel` | `cancel_template_dry_run` → updated `TemplateDryRunJob` (`200`) |
| `PATCH /versions/{version_id}/dry-run/{job_id}/cancel` | `cancel_template_dry_run_with_patch` → updated `TemplateDryRunJob` (`200`) |
| `GET /versions/{version_id}/dry-run/{job_id}/resources` | `template_dry_run_resources` → `Vec<Resource>` |
| `GET /templates/{template_id}/versions/{version_id}/dry-run/{job_id}/resources` | `template_dry_run_resources_on_template` → `Vec<Resource>` |
| `GET /versions/{version_id}/dry-run/{job_id}/matched-provisioners` | `template_dry_run_matched_provisioners` → `MatchedProvisioners` |
| `GET /templates/{template_id}/versions/{version_id}/dry-run/{job_id}/matched-provisioners` | `template_dry_run_matched_provisioners_on_template` → `MatchedProvisioners` |
| `GET /templates/examples` | `template_examples` → `TemplateExampleList` (`{examples, total}`) |
| `GET /templates/examples/{example_id}` | `template_example` → `TemplateExample` |
| `GET /templates/examples/{example_id}/archive` | `download_template_example` → `DownloadedFile` (raw tar bytes + content type) |

Only resources and matched-provisioners have nested template dry-run forms.
There is no mounted nested dry-run create/get/log/cancel route and none was
invented. Every exposed method above is mounted, so this lane adds no
`Unsupported` refusal and no fake transport. The existing flat-version PATCH
refusal remains unchanged. Dry-run resources before completion surface the
server's real `400 VALIDATION_FAILED`; cancellation conflicts and example 404s
also decode through the existing error envelope, including raw downloads.

### Shared DTOs and Coder SDK comparison

`libredev-types/src/templates.rs` adds:

- `CreateTemplateVersionDryRunRequest`: strict `{workspace_name,
  rich_parameter_values, variable_values}` body with empty collections omitted;
  `user_variable_values` is a deserialization alias **only for the mounted
  map shape**. Debug redacts both value collections.
- `TemplateDryRunJob`: the mounted `ControlJobView` verbatim (`id`,
  `template_version_id`, `initiator_id`, `status`, `tags`, optional
  `error`/`error_code`, and created/started/completed/canceled timestamps).
- `TemplateExample` and `TemplateExampleList`: the manifest row
  (`id`, `name`, `description`, `icon`, `tags`, `path`, `markdown`) and its
  `{examples, total}` envelope.

All four are registered in `libredev-types/src/openapi.rs`. Existing
`JobStatus`, `JobLog`, `Resource`, and `MatchedProvisioners` DTOs are reused;
the raw example archive reuses `get_bytes`/`finalize` and the generalized
`DownloadedFile` container. No transport behavior was replaced.

Coder parity is semantic, not a license to copy incompatible JSON:

- Coder create/get return a full `ProvisionerJob`; LibreDev returns the smaller
  `ControlJobView` above. The shared DTO intentionally does not claim queue,
  input, source-file, or worker fields that this route never emits.
- Coder's `user_variable_values` is `[]VariableValue`; LibreDev accepts a map
  under `variable_values` or the map-valued `user_variable_values` alias. The
  Coder array representation is deliberately rejected rather than silently
  misinterpreted.
- Coder exposes streaming dry-run logs. LibreDev additionally supports a JSON
  page with `follow=false`; SSE remains real. The server's final
  `event: terminal` status frame is not a `JobLog` and is documented/tested
  separately rather than synthesized as one.
- Coder cancellation uses PATCH and ignores a successful body. LibreDev mounts
  POST and PATCH and returns the updated control job with `200`; both methods
  decode that actual body.
- Coder `StarterTemplates` decodes a bare array and its example DTO has `url`.
  LibreDev returns `{examples, total}` and includes repository `path` instead;
  detail and raw archive routes are additional mounted surfaces.

### Contract tests and verification

Three types unit tests pin strict dry-run request serialization (including the
map-only alias and redaction), ControlJobView pending/failed shapes, and full /
empty example envelopes. Five wiremock contracts pin exact methods, paths,
queries and bodies; create/get and both cancellation verbs; JSON and SSE logs
(with cursor and terminal frame); empty and populated flat/nested resources;
zero/nonzero matched-provisioner diagnostics; full/empty example envelopes;
raw non-UTF-8 archive bytes; and validation/conflict/not-found errors.

Final green runs:

- `cargo test -p libredev-types --all-features` — 61 unit/integration tests
  plus doc-tests.
- `cargo test -p libredev-client --all-targets` — 68 tests, including all 27
  route-contract tests.
- Clippy all targets/features passed with `-D warnings` while allowing only
  pre-existing lint categories: `derivable_impls` (`apps.rs`), 
  `trivially_copy_pass_by_ref` (`builds.rs`), and the older route contract
  file's `assert_is_empty`, `too_many_lines`, and `uninlined_format_args`.
  A completely unallowed strict run still reports those pre-existing items;
  the new-code warnings found during this lane were fixed, and no out-of-scope
  files were edited to silence them.

### Surface-owner handoff

New utoipa schema names are `CreateTemplateVersionDryRunRequest`,
`TemplateDryRunJob`, `TemplateExample`, and `TemplateExampleList`. Surface rows
can reference these schemas (and the existing `Resource`,
`MatchedProvisioners`, and `JobLog`) or retain their current inline documents.
The surface owner should choose the references and regenerate `openapi.json` /
`types.gen.ts`; this lane intentionally did not edit either generated artifact
or `surface.rs`. Coder-based consumers must adapt the deliberate response,
classic-variable, cancellation-body, and example-envelope differences above.

## Template-extra SDK capability alignment (2026-12-23 follow-up)

Added the previously silent mounted surfaces without editing the active
`templates.rs` or app-sharing schema files. New wire DTOs live only in
`crates/libredev-types/src/template_extra.rs`; `lib.rs` and `openapi.rs` have
only module/registration changes. Existing template/version/file/dry-run/example
methods and the raw-body transport remain intact.

### Mounted routes and exact client methods

| Mounted route | Client method / result |
| --- | --- |
| `GET /templates/builder/bases` | `template_builder_bases` → `TemplateBuilderBasesResponse` |
| `GET /templates/builder/modules[?base=]` | `template_builder_modules(Option<&str>)` → `TemplateBuilderModulesResponse` |
| `POST /templates/builder/compose` | `template_builder_compose` → `TemplateBuilderComposeResponse` |
| `POST /templates/{template_id}/versions/{version_id}/parameters/evaluate` | `evaluate_template_parameters` → `EvaluateParametersResponse` |
| `GET /templates/{template_id}/versions/{version_id}/parameters/evaluate-ws` | `evaluate_template_parameters_ws` → `ParameterEvaluationStream` |
| `GET /templates/{template_id}/permissions` | `template_permissions` → `TemplatePermissionsView` |
| `PUT /templates/{template_id}/permissions` | `put_template_permission` → updated `TemplatePermissionsView` |
| `DELETE /templates/{template_id}/permissions` | `delete_template_permission` → updated `TemplatePermissionsView` (body required) |
| `GET /templates/{templateId}/schedule` | `template_schedule` → `TemplateScheduleView` |
| `PUT /templates/{templateId}/schedule` | `put_template_schedule` → updated `TemplateScheduleView` |
| `GET /versions/{version_id}/external-auth` | `template_version_external_auth` → `Vec<TemplateVersionExternalAuth>` |
| `GET /templateversions/{version_id}/external-auth` | `template_version_external_auth_coder` → same bare array |

For `workspaces/scheduling.rs`, the new surface is the template-specific
GET/PUT pair above. The already-present workspace scheduling/extend/PATCH
methods were preserved unchanged; the separate user/deployment quiet-hours
routes were not part of this template-schedule lane. No Coder-only builder
`/compose/template` or session routes were invented because they are not
mounted here.

### New DTOs and transport

`template_extra.rs` registers these utoipa schemas:

- Builder: `TemplateBuilderVariableOption`, `TemplateBuilderVariable`,
  `TemplateBuilderPrerequisite`, `TemplateBuilderBaseAgent`,
  `TemplateBuilderBase`, `TemplateBuilderModule`,
  `TemplateBuilderBasesResponse`, `TemplateBuilderModulesResponse`,
  `TemplateBuilderComposeModule`, `TemplateBuilderComposeRequest`,
  `TemplateBuilderComposeFile`, `TemplateBuilderComposeResponse`.
- Evaluation: `EvaluateParametersRequest`, `EvaluatedParameter`,
  `ParameterDiagnostic`, `EvaluateParametersResponse`,
  `EvaluateParametersWsRequest`, `EvaluateParametersWsError`,
  `EvaluateParametersWsResponse`.
- Permissions: `TemplatePermissionMutation`, `TemplatePermissionGrant`,
  `TemplatePermissionsView`.
- Schedule: `TemplateScheduleView`, `UpdateTemplateScheduleRequest`.

The existing `TemplateVersionExternalAuth` DTO is reused unchanged; the
handler returns that exact type and no unexpected wire-shape change was found.
Compose values remain JSON values (including numbers/bools), and compose
request Debug output redacts base/module values. Permission DELETE keeps an
absent `actions` list distinct from a targeted list. Schedule day fields remain
`u8` bitmaps, not Coder weekday arrays.

`ParameterEvaluationStream` uses the workspace's existing rustls
`tokio-tungstenite` stack. It supports bearer and cookie handshake credentials,
64 KiB frame limits, ping/pong, clean close, and API-envelope decoding for failed
upgrades. The server sends no initial frame: callers `send` an
`EvaluateParametersWsRequest`, then `next` and correlate the string `id`.
Structured API errors and malformed-frame string errors are separate variants;
binary frames and invalid JSON are errors, never fake successful evaluations.
There are **no intentional `Unsupported` methods** in this lane because the
mounted WebSocket transport was implemented.

### Coder counterparts / intentional wire differences

- Coder builder uses `/templatebuilder/...`, `{bases}`/`{modules}` without
  `total`, different base/module field names, `base_template_id`, string-valued
  variable maps, and raw tar compose responses. LibreDev uses
  `/templates/builder/...`, adds `total`, uses `base_id`/JSON values, and returns
  a file preview plus base64 archive, hash, and warnings. The mounted shapes are
  what the new DTOs pin.
- Coder dynamic evaluation uses `/templateversions/{version}/dynamic-parameters`
  with `inputs`, numeric IDs, owner IDs, and an initial socket response.
  LibreDev uses the nested template/version paths, `parameters`/`previous`
  arrays, string IDs, `ok`/error envelopes, and no initial frame. One-shot and
  WebSocket methods follow LibreDev, not those Coder JSON shapes.
- Coder template ACL uses `/templates/{id}/acl` and role maps. LibreDev mounts
  `/permissions` with principal-type/id/action mutations and a resolved grant
  view; all three verbs are implemented with bodies where required.
- Coder represents schedule requirements inside template metadata and updates
  them through template PATCH. LibreDev mounts a dedicated schedule GET/PUT
  with bitmap fields, allow-user flags, and `can_update`; the new DTOs preserve
  that mounted representation.
- Coder's `/templateversions/{version}/external-auth` alias is also mounted in
  LibreDev, so both it and `/versions/{version}/external-auth` are covered.

### Tests and verification

Three new types unit tests cover compose JSON/redaction, one-shot and WebSocket
evaluation shapes (including empty results and both error variants), and
permission/schedule optional-field serialization. Eight new client contracts
cover builder catalogs/compose and errors, one-shot evaluation and errors,
permission grant/revoke/empty/validation paths, schedule read/update/empty/
validation paths, both external-auth aliases, and a real in-process Axum
WebSocket upgrade with correlated success, empty, structured-error,
malformed-frame, and invalid-JSON responses plus anonymous handshake rejection.

- `cargo test -p libredev-types --no-default-features`: **61 passed**.
- `cargo test -p libredev-client --all-targets`: **76 passed** (14 unit, 27
  client, 27 existing route contracts, 8 new template-extra contracts).
- `cargo clippy -p libredev-client --all-targets` and the types no-default
  targets pass with `-D warnings` while allowing only the repository's existing
  lint categories (`derivable_impls`, `trivially_copy_pass_by_ref`, and the old
  route-contract `assert_is_empty`/`too_many_lines`/`uninlined_format_args`).
  The new template-extra test target is clean without those test-file allowances.
- **Concurrent-schema-owner blocker:** the final
  `cargo check -p libredev-types --all-features` / all-features test attempt is
  currently blocked by edits in the forbidden `templates.rs` (`enum(...)` at
  line 160 and `additional_properties` at line 341, with resulting missing
  `ToSchema` derives). That file was not edited here. Re-run the all-features
  types tests/clippy after the schema owner settles; the new module itself
  compiled with utoipa before that concurrent edit began.

### Surface-owner handoff

The surface owner can reference the 24 new schema names above from the corresponding
builder/evaluation/permission/schedule rows, or leave rows inline and regenerate
`openapi.json` / `types.gen.ts` after the concurrent schema edit settles. No
`surface.rs`, generated artifact, server, migration, or authorization file was
changed. The two external-auth aliases should both remain documented; the
LibreDev builder, evaluation, ACL, and schedule shapes should not be replaced
with Coder's incompatible counterparts.
