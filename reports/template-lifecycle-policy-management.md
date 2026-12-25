# Template lifecycle-policy management surface

Date: 2026-12-23

Closes the two template-policy audit findings on the management surface:
`allow_user_cancel_jobs` and the four timing columns (`failure_ttl_ms`,
`dormant_after_ms`, `auto_delete_when_dormant_ms`, `activity_bump_ms`) are
now exposed through template create, the sparse metadata PATCH, and the
schedule contract — server DTOs/store/handlers, a focused typed client
module, and the template settings UI. No migration was needed and none was
claimed.

## Schema verification (no migration)

All five columns exist in `crates/libredev-db/migrations/0001_baseline_core.sql`
(templates table, ~lines 351-358): the four timing columns `BIGINT NOT NULL`
with defaults `0, 0, 0, 3600000` and `allow_user_cancel_jobs BOOLEAN NOT NULL
DEFAULT TRUE`. This lane only surfaced them; the DB posture is unchanged.

## Propagation decision (deliberate, documented)

Policy changes apply to **existing** workspaces — there is nothing to
propagate because nothing is copied. Verified by reading the enforcement
SQL, not guessed:

- Scheduler candidacy (`scheduler/runner.rs` ~311-324) and the dormancy
  snapshot query (~340-363) JOIN `templates t ON t.id = w.template_id` and
  read `t.dormant_after_ms`, `t.auto_delete_when_dormant_ms`,
  `t.failure_ttl_ms` live on every sweep.
- The activity bump (`workspaces/usage.rs` ~230-266) reads
  `t.activity_bump_ms` live per usage ping.
- Cancellation enforcement (other lane) reads `t.allow_user_cancel_jobs`
  live at request time.

Two honest caveats pinned by tests and surfaced in the UI save notice:

1. **Dormancy is one-way.** Setting `dormant_after_ms` back to 0 (or a
   larger window) does not wake workspaces already marked `dormant_at`.
2. **Auto-delete gating is live but time-of-no-return exists.**
   Already-dormant workspaces are only deleted while
   `t.auto_delete_when_dormant_ms > 0` AND the stored deletion instant has
   passed; zeroing the column stops future deletions (including for
   already-dormant workspaces whose deletion instant has not arrived).

`workspace lifecycle_policies live on the template row only` is pinned by an
`information_schema` assertion — no per-workspace copy can go stale.

## Wire contract (uniform across the three surfaces)

- **Three states.** Absent (or explicit `null`) on a write = *leave the
  stored value unchanged*; `0` = *explicitly disabled*; `false` = *flag off*.
  On a read, absence (`Template` row DTO only) means the deployment predates
  the columns — never 0/`false`. The schedule view (`TemplateScheduleView`)
  always emits all five keys (current deployments), so there absence cannot
  occur.
- **Validation.** Negative timings are refused with
  `400 VALIDATION_FAILED` naming the field (create, PATCH, and schedule PUT
  alike). i64 overflow is refused earlier by serde on both sides.
- **Strict bodies.** `CreateTemplateBody` is `deny_unknown_fields`; the new
  keys were added to the server body and the shared `CreateTemplateRequest`
  simultaneously.
- **Sparse PATCH.** `update_template_on` and `put_template_schedule` extend
  the existing `COALESCE($n, col)` merge updates; `Some(0)` writes, `None`
  preserves. The lifecycle PATCH audit now carries explicit
  old/new diff entries for exactly the changed policy keys (registry stays
  untouched — `with_template_ttl_diff` covers all seven knobs) and the
  full-row snapshot includes them; audit + outbox ride the mutation
  transaction (`record_audit_tx`).

## What changed (owned files only)

### `libredev-types`

- `templates.rs`: five fields on `Template` (tolerant `Option` +
  `skip_serializing_if` + `required` annotations, mirroring
  `default_ttl_ms`), `CreateTemplateRequest`, and `UpdateTemplateRequest`
  (merge semantics documented per field). Wire tests: absent/null/zero
  kept apart, sparse patch serializes to exactly the sent keys, overflow
  refused at decode.
- `template_extra.rs`: `TemplateScheduleView` gained the five keys
  (non-optional, like its neighbors); `UpdateTemplateScheduleRequest`
  gained the five optional merge keys. Merge-document test extended.

### `libredev-server`

- `templates/store.rs`: `TemplateRecord` / `NewTemplate` / `TemplatePatch`
  fields; `TEMPLATE_COLUMNS`, `template_from_row`, create INSERT, PATCH
  COALESCE UPDATE; in-memory store parity; schema-default constants
  (`DEFAULT_TEMPLATE_ACTIVITY_BUMP_MS = 3_600_000`, etc.). Unit tests:
  omitted-keys land on defaults, explicit 0/false survive, sparse PATCH
  keeps omitted keys, `allow_user_cancel_jobs` round-trips both ways.
- `templates/handlers.rs`: `CreateTemplateBody` keys + non-negative
  validation + `NewTemplate` wiring (create audit snapshot/diff flows
  through the extended helpers unchanged).
- `templates/lifecycle.rs`: PATCH validation + sparse mapping for all five
  keys; `snapshot()` includes them; `with_template_ttl_diff` generalized to
  emit explicit diff fields for all seven lifecycle knobs; empty-document
  hint updated.
- `workspaces/scheduling.rs`: schedule view/PUT gained the five keys
  (view reads them via a route-local point read of the `templates` row —
  `workspaces/store.rs::TemplateRow` is a hot file owned elsewhere and
  stays untouched); non-negative validation before the transaction;
  COALESCE UPDATE extended.

### `libredev-client`

- New `template_policies.rs` (registered in `lib.rs` only):
  `TemplatePolicyPatch` (sparse, zero-explicit), `TemplatePolicies`
  projection, `template_lifecycle_policies`,
  `update_template_lifecycle_policies` (PATCH),
  `template_schedule_policies`, `update_template_schedule_policies` (PUT;
  sends policy keys only, never the bitmap fields). Wiremock tests pin the
  exact bodies and the 400 decode. No new routes, no `endpoints.rs` growth.
- `tests/template_extra.rs`: schedule mocks now answer the five new
  required view keys and pin their decode.

### Site (`site/`)

- `src/lib/api/templates.ts`: `TemplateRecord` + `UpdateTemplateInput`
  policy keys (optional, rollout-tolerant, zero semantics documented).
- `src/lib/api/workspaces.ts`: `TemplateScheduleView` keys.
- `src/lib/api/queries/templates.ts`: `templateKeys.schedule(id)` (nested
  under `templateKeys.all`, so every template write invalidates it) +
  `templateScheduleQueryOptions`.
- New `src/lib/template-policies.ts` (+ `template-policies.test.ts`):
  seed/validate/sparse-diff (`buildTemplatePoliciesUpdate` — empty input =
  unchanged, `0` = explicit disabled write, negatives throw client-side
  like the server refuses them), status projection
  (`Disabled`/duration/`Unknown`), cancellation label, and the honest
  propagation save notice.
- `templates/[name]/settings/+page.svelte`: "Lifecycle policies" section —
  schedule-contract status panel with loading/error/empty states, editor
  card with per-field zero-disabled help (live switches to the Disabled
  label when the input reads `0`), own mutation with pending/success/error
  states, reset, and a single `templateKeys.all` invalidation.
- New `settings/route.test.ts`: source-level contract for the card
  (mutation wiring, state coverage, no empty/malformed sends,
  invalidation, honest notice) in the prebuilds-route style.

### Server integration tests

`tests/templates_lifecycle_pg.rs` gained four pg tests (written, NOT run —
WRITE-ONLY lane):

1. `create_applies_schema_defaults_keeps_explicit_zero_and_refuses_negatives`
   — defaults on omission, zero/false survival, per-field negative 400s,
   overflow 400, zero orphan rows.
2. `sparse_policy_patch_keeps_omitted_values_and_audits_only_changes` —
   COALESCE merge, audit diff carries exactly the changed keys' old/new,
   outbox count tracks the transaction, refused PATCH writes nothing.
3. `schedule_contract_reads_merges_and_refuses_lifecycle_policies` — view
   defaults, sparse PUT merge, empty PUT no-op, negative 400.
4. `lifecycle_policies_live_on_the_template_and_reach_existing_workspaces`
   — no `workspaces` copies; live JOIN sees new values for the existing
   workspace; auto-delete gate flips off at zero.

Client schedule fixtures and the types/test-module cases complete the
matrix. Re-run when the tree compiles:
`cargo test -p libredev-types`, `cargo test -p libredev-client`,
`cargo test -p libredev-server --test templates_lifecycle_pg`, and
`pnpm -C site test -- template-policies settings/route`.

## Exact handoffs

- **Surface owner (content-only regen):** `openapi.json`,
  `site/src/lib/api/types.gen.ts`, and any OpenAPI inventory snapshots need
  regeneration — added properties: `Template`/`CreateTemplateRequest`/
  `UpdateTemplateRequest` (+5), `TemplateScheduleView` (+5 required),
  `UpdateTemplateScheduleRequest` (+5 optional). No routes changed, so the
  route inventory is untouched.
- **Cancellation-enforcement lane:** the column is now manageable end to
  end; joint review note — enforcement must keep the semantics the
  management surface documents: `allow_user_cancel_jobs=false` restricts
  only *non-owner cancellation of running jobs*; owner cancellation and
  pending-job cancellation are unaffected, and the read must stay live
  (per-request), matching the documented propagation. The audit diff key
  `allow_user_cancel_jobs` is already recorded on PATCH.
- **`workspaces/store.rs` owner:** `TemplateRow`/`fetch_template` remain
  policy-free by design; if the workspace surface ever wants these values
  on the row, coordinate — the schedule route deliberately point-reads the
  `templates` row instead of growing the shared struct.
- Prior note superseded: `reports/lifecycle-automation-notifications-lane.md`
  §Site ("template settings form exposes no lifecycle gate inputs") no
  longer holds for the policy columns — the settings page now edits them
  through the typed merge contract; `default_ttl_ms`/`autostop_warn_ms`
  editors remain that lane's scope.

---

## 2026-12-25 addendum — gate 143 contract correction

The cancellation paragraph above is retained as history but its shorthand was
ambiguous. The enforced and now-documented rule is: when
`allow_user_cancel_jobs=false`, ONLY a caller who passes the normal
authorization ceiling AND has the **deployment owner role** may override the
running-job restriction. Workspace ownership alone does not override it, and
pending-job cancellation remains exempt. Generic dual ceilings, fail-closed
behavior, and the owner-role-only enforcement in `builds/cancel_policy.rs` are
unchanged.

The same addendum records two deadline-contract repairs: live autostart
eligibility now gates the shared autostart+effective-TTL refinement, and a
100-year management ceiling plus legacy policy-load validation prevents
`i64::MAX` durations from silently becoming absent deadlines. See
`reports/cancellation-deadline-contract-repair.md` for exact semantics, tests
written but not run, and surface/validation handoffs.
