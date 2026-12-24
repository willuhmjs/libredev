# Prebuild authorization & deprecated-template lane — final report

Scope owned by this lane: `crates/libredev-server/src/prebuilds/*`, the
workspace create/claim preflight in `workspaces/mod.rs` + `workspaces/store.rs`,
the prebuild site surface (API client, queries, settings page), migration
`0049`, and the focused PG test suites. Nothing outside these areas was
authored; one repo-wide formatting side effect is disclosed below.

## What shipped

### 1. Pool routes on the shared scoped template authorizer

`prebuilds/handlers.rs` no longer gates pool verbs on "manage scope + org
membership". Every pool/preset route now resolves the template row and runs
the action through the same funnel and step-for-step semantics as
`templates::lifecycle::authorize_template`:

- `Authz::resolve_user` role grants, intersected with the credential's
  derived scope (`resolved.actor.scope = auth.authorization_scope()`);
- the creator-owner floor (`Grant::allow(Level::User, template, "*")`);
- the fully attributed resource (`id`/owner/organization/`Acl::from_columns`);
- action-appropriate verbs: `Read` for list/status/presets, `Update` for
  pool writes + preset invalidation, `Delete` for pool delete;
- existence-hiding preserved: readable-but-insufficient → 403, not even
  readable → 404;
- writes keep the coarse token gate `template:manage` in front of RBAC.

**Deliberate behavior changes** (pinned by
`pool_routes_run_through_the_template_authorizer`):

- Organization membership alone no longer sees pool routes. The engine has
  no org-member default read and migrations seed no built-in `role_grants`,
  so pool visibility is creator/deployment-owner/role-granted/template-ACL
  only. Baseline's "org member sees their org's pools" is gone by design —
  grant a role (org-level `template` read/update) to restore it per org.
- Outsider and non-creator members now get **404** (not 403) on list and
  write, because the engine denies `Read` and the 403-vs-404 fallback hides
  existence. `pool_api_and_claims_are_org_isolated` was updated accordingly.
- A resource-allow-listed PAT intersects even the creator floor: a creator
  PAT allow-listed to a foreign id gets 404, not 403.

### 2. Claim parity + in-transaction re-checks

- Dedicated claim (`POST /workspaces/claim-prebuild`) runs the full
  create/claim preflight (`claim::check_claim_preflight`): template exists
  and is org-visible (404 otherwise, exactly like the cold create), not
  deprecated (409) — **before** any member is consumed.
- `try_claim` re-verifies deprecation as defense in depth
  (`ClaimRefusal::DeprecatedTemplate`), and the claim transaction re-checks
  the decisive facts (`claim_template_tx` now carries `organization_id` +
  `deprecated_reason`; org membership via `is_org_member_tx`) immediately
  before the ownership rewrite and build enqueue — a template deprecated or
  a membership revoked in the preflight→tx window rolls the claim back with
  the member and quota untouched.
- The inline preset-backed create rides `WorkspaceService::create`, whose
  deprecation gate (below) fires before the inline claim branch.

### 3. Deprecated templates refuse new workspaces everywhere

`workspaces/store.rs` `TemplateRow`/`fetch_template` now carry
`deprecated_reason`; `WorkspaceService::create` refuses a deprecated
template with **409** right after the org-membership check, which covers the
direct create, the inline preset claim, and the dedicated endpoint's cold
fallback. Start/stop/update of existing workspaces never consult the gate
(`deprecated_template_refuses_new_workspaces_and_leaves_existing_running`,
plus the every-entry-path test in the prebuild suite, pins both halves).
Pool administration deliberately stays open on a deprecated template —
admins must always be able to size pools down; only create/claim refuses.

### 4. Operational controls (durable, audited, RBAC-gated)

- **Global reconciliation pause**: `PUT`/`GET /prebuilds/reconciliation`,
  durable in the `settings` KV (`prebuilds.reconciliation_paused`; malformed
  values fail closed = paused). The sweep checks it after its advisory lock
  and before loading any pool target; claims and pool writes keep working.
  Gated on the `deployment` pseudo-resource with the scheduling-lane
  fail-close for resource-restricted PATs. Each toggle writes its audit row
  in the same transaction as the flag.
- **Per-preset invalidation**: `POST /templates/{template_id}/presets/{preset_id}/invalidate`
  (template `Update` RBAC + `template:manage` token gate) stamps
  `template_presets.invalidated_at = now()` with its audit row in one
  transaction. The sweep drains every non-claimed member created before the
  stamp through the standard delete-build path (audited as
  `prebuild_preset_drain`) and the deficit refills fresh. Idempotent and
  level-triggered: post-stamp members survive later sweeps.

### 5. Migration `0049_prebuild_preset_invalidation.sql`

`ALTER TABLE template_presets ADD COLUMN invalidated_at timestamptz` (NULL =
never invalidated; no backfill, no index). Chosen over the `settings` KV
because pools compare `prebuild_instances.created_at` against the stamp per
pool row in the existing `template_presets` join — a key/value blob cannot
row-compare. The global pause, by contrast, did fit `settings` (no
migration). Verified against fresh migration runs in every `prebuilds_pg`
test.

### 6. Site surface

- `site/src/lib/api/prebuilds.ts`: `getReconciliationState`,
  `setReconciliationPaused`, `invalidateTemplatePreset` (+ wire types,
  updated contract notes: authorizer semantics, 404/403 mapping, 409 claim
  refusals).
- `site/src/lib/api/queries/prebuilds.ts`: reconciliation query + pause
  mutation + invalidate mutation (`prebuildKeys.reconciliation`).
- Settings page: pause/resume banner (hidden for non-deployment admins where
  the state read 403s, by design) and a per-pool-row **Invalidate** button.
- `svelte-check`: 0 errors; `vitest`: green.

## Tests (all against real Postgres)

- `prebuilds_pg`: **12/12** — the 8 baseline tests (two with updated
  existence-hiding expectations) plus:
  `pool_routes_run_through_the_template_authorizer` (creator floor,
  two-org isolation, org role allow, org-level explicit deny → 403 vs 404,
  restricted-PAT allow-list intersection, creator delete),
  `deprecated_templates_refuse_new_workspaces_on_every_entry_path` (direct /
  inline / dedicated warm claim / foreign claimer 404 / existing claimed
  workspace continuity / marker lift),
  `global_pause_freezes_and_resumes_the_sweep` (deployment RBAC, pool writes
  while paused, sweep freeze + resume, two audit rows),
  `preset_invalidation_drains_and_refills_warm_members` (RBAC/ownership,
  stamp + audit, drain + refill in one sweep, level-triggered re-sweep,
  refill reaches ready).
- `workspaces_pg`: **21/21** including the new deprecation test.
- `workspace_authz_pg`: 13/13 (lane changes did not disturb the authz lane).
- `libredev-cli workspace_lifecycle`: 10/10 (verified earlier for the CLI lane).

## Handoffs

### OpenAPI surface owner (blocks `xtask surface --check` + `tests/openapi_inventory.rs`)

New routes are `Mount::Api("/api/v1")` under the existing
`("prebuilds/handlers.rs", "routes", Mount::Api("/api/v1"))` manifest entry in
`tests/openapi_inventory.rs` (no manifest edit needed), but `surface.rs` needs
hand-written ops and the `openapi.json` snapshot regen for:

1. `GET /api/v1/prebuilds/reconciliation` → 200 `{"reconciliation_paused": bool}`;
   403 (deployment RBAC; resource-restricted PATs fail closed).
2. `PUT /api/v1/prebuilds/reconciliation` → body `{"paused": bool}` (required),
   200 same view; 403.
3. `POST /api/v1/templates/{templateId}/presets/{presetId}/invalidate` →
   200 `{"preset_id": uuid, "invalidated_at": date-time}`; 403 readable-but-
   insufficient, 404 foreign template or foreign/unknown preset.

Also worth documenting on the existing claim op: `409 CONFLICT` when the
template is deprecated (message names the cause; there is no validations
field on conflict errors — see note below).

### Rust client endpoints owner

Typed methods for the same three routes (paths above; DTOs as defined in
`prebuilds/handlers.rs`: `ReconciliationView`, `ReconciliationRequest`,
`PresetInvalidationView` — all snake_case). No auth surface change: same
bearer/CSRF behavior as the existing pool endpoints.

### Templates lane (informational)

Template deprecation intentionally does **not** freeze pools: pool PUT stays
allowed (size-down must always work) and reconcilers keep their normal
convergence. New workspaces (direct/inline/warm claim) refuse; that refusal
lives entirely in the prebuilds/workspaces lanes.

### Error-envelope note

`libredev_common::Error::conflict(..).with_validation(..)` is a silent no-op
(the `Conflict` variant has no `validations` field), so the deprecation
refusals deliberately carry their machine signal in the `CONFLICT` code plus
message prose, matching how the baseline pool-conflict refusals behave.

## Build-gate status & external issues (recorded, not worked around)

- `cargo fmt --all --check`: **green** repo-wide. Disclosure: `cargo fmt --all`
  also whitespace-normalized other lanes' unformatted WIP files (agent/mesh,
  CLI migrate, templates, boot, xtask…). No content changed; formatting was
  the repo gate those files must satisfy anyway.
- `cargo clippy -p libredev-server --all-targets`: **zero findings in any
  lane-owned file** (verified via path filter). The `-D warnings` gate
  currently cannot reach the server crate because dependency crates fail on
  other lanes' uncommitted WIP (`libredev-types`, `libredev-notify`,
  `libredev-agent-api`, `libredev-mesh-proto`), plus these known server-side
  externals: 2× `E0433 lib rede v_mesh::ws` feature-flag (mesh lane; only
  bites `--lib`-only checks — test builds unify the feature via the
  `libredev-agent` dev-dep), `pat_scope` borrow-after-move in
  `authorization/engine.rs` lib unit tests (authz lane), and `From<&&str>`
  errors in `authorization/resolve.rs:288/291` (authz lane, appeared during
  this session's final verification run).
- Migration inventory: `0049_prebuild_preset_invalidation.sql` is this lane's
  only schema change (prefix documented above).

## Rust client handoff addendum — 2026-12-23

Implemented the typed prebuild authorization client surface in
`crates/libredev-types/src/templates.rs` and the prebuild section of
`crates/libredev-client/src/endpoints.rs`:

- `ReconciliationView { pub reconciliation_paused: bool }`
- `ReconciliationRequest { pub paused: bool }`
- `PresetInvalidationView { pub preset_id: uuid::Uuid, pub invalidated_at: chrono::DateTime<chrono::Utc> }`

Every field is required and non-nullable, matching the handler structs. The
client methods are:

- `pub async fn prebuild_reconciliation(&self) -> Result<types::ReconciliationView>`
  (`GET /prebuilds/reconciliation`)
- `pub async fn put_prebuild_reconciliation(&self, request: &types::ReconciliationRequest) -> Result<types::ReconciliationView>`
  (`PUT /prebuilds/reconciliation`, required `{"paused": bool}` body)
- `pub async fn invalidate_prebuild_preset(&self, template_id: types::Id, preset_id: types::Id) -> Result<types::PresetInvalidationView>`
  (`POST /templates/{template_id}/presets/{preset_id}/invalidate`, empty body)

They use the existing `get`/`put`/`post_empty` plumbing, so bearer, cookie CSRF,
and API error-envelope behavior are unchanged. Existing pool, preset, and claim
methods and wire shapes are preserved. The claim documentation notes that a
deprecated template returns `409 CONFLICT` with the cause in the message and no
validation entries.

Focused DTO and client wire-contract tests cover exact paths, verbs, bodies,
success decoding, required/non-null fields, deployment/template RBAC 403s,
foreign-template and foreign/unknown-preset 404s, bearer/CSRF behavior, and the
claim 409 contract. Validation results:

- `cargo test -p libredev-types --test prebuild_authorization`: **2 passed**.
- `cargo test -p libredev-client --test prebuild_authorization_contracts`: **6 passed**.
- `cargo test -p libredev-types -p libredev-client`: **all tests passed**.
- `cargo test -p libredev-client`: **87 passed, 0 failed** (plus 0 doc-tests).
- `cargo fmt --all -- --check`: **green**.
- `git diff --check` for the lane files: **green**.

Follow-up inference fix: the preset invalidation fixture now binds
`expected_invalidated_at` explicitly as `chrono::DateTime<chrono::Utc>` before
parsing the RFC 3339 string (`prebuild_authorization_contracts.rs:119-121`).
This removes the `DateTime<_>` inference ambiguity without changing the DTO or
wire assertions; no deployment-metadata files were edited.
