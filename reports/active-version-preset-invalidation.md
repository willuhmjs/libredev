# Active-version preset bulk invalidation

## What changed

- `crates/libredev-server/src/prebuilds/store.rs`
  - Added `PresetStamp` (one stamped row: id + durable instant) plus two
    transaction-scoped helpers next to the per-preset `invalidate_preset_tx`:
  - `lock_template_for_invalidation_tx` — `SELECT ... FROM templates WHERE
    id = $1 AND deleted_at IS NULL FOR UPDATE`, returning the same
    `TemplateTarget` shape `load_template` reads. This is the row the
    templates lane locks when it moves `active_version_id`, so a republish
    can never interleave between the bulk sweep's eligibility read and its
    stamps. `None` (missing/soft-deleted) maps to the route's existence-
    hiding `404`.
  - `bulk_invalidate_active_version_presets_tx` — one statement stamps every
    preset of the (template, active version) pair:
    `UPDATE template_presets tp SET invalidated_at = $3 FROM template_versions
    tv WHERE tp.template_version_id = tv.id AND tv.id = $1 AND tv.template_id
    = $2 RETURNING tp.id, tp.invalidated_at ORDER BY tp.name, tp.id`. The
    eligibility re-check lives inside the statement (a preset not of this
    template's active version matches nothing), the `UPDATE` itself takes the
    row locks (concurrent per-preset invalidations serialize row-by-row), and
    the caller-supplied instant makes the whole sweep share one stamp that is
    echoed even for an empty set.
- `crates/libredev-server/src/prebuilds/handlers.rs`
  - Registered `POST /templates/{template_id}/prebuilds/invalidate`
    (`bulk_invalidate_active_version_presets`) in `routes()`.
  - Handler flow: `require_scope(SCOPE_TEMPLATE_MANAGE)` →
    `load_pool_template` → `authorize_template_action(Action::Update)` (byte-
    identical gate to the per-preset route: creator floor, resolved-role
    intersection, PAT resource-allow-list ceiling, `404` existence hiding,
    `403` readable-but-insufficient) → one transaction that locks the
    template row, re-reads `active_version_id` **under** the lock (`409` with
    validation `template_id: "template has no active version"`, exactly the
    put_pool conflict, when `NULL`), runs the bulk statement, and per stamped
    preset writes one audit row (kind `prebuild_preset_bulk_invalidate`,
    envelope carrying `template_id`, `active_version_id`, `invalidated_at`,
    `user_id` set to the caller) plus — when the recorder exports — one
    `AuditOutbox::enqueue_tx` row, following the claim transaction's
    precedent so audit and export ride the same commit. Single `tx.commit()`.
  - Local view `BulkPresetInvalidationView { active_version_id,
    invalidated_at, preset_ids }`, deliberately module-owned like the
    existing local `PresetInvalidationView` (no `libredev-types` growth;
    OpenAPI registration is a surface-lane handoff, below).
  - Module header docs updated to name the bulk route.
- `crates/libredev-client/src/prebuild_invalidation.rs` (new module)
  - `ActiveVersionPresetInvalidationView` (local serde DTO mirroring the
    wire view; `types::Id` timestamps/dates as everywhere) and
    `Client::invalidate_active_version_presets(template_id)` via
    `post_empty` — no body, so CSRF/cookie behavior comes free from the
    shared plumbing.
- `crates/libredev-client/src/lib.rs` — `pub mod prebuild_invalidation;`
  registered with a lane comment; `endpoints.rs` untouched.
- `site/src/lib/api/prebuilds.ts` — `BulkPresetInvalidation` interface +
  `invalidateActiveVersionPresets(templateId)`; route list header updated.
- `site/src/lib/api/queries/prebuilds.ts` —
  `invalidateActiveVersionPresetsMutationOptions` keyed under
  `prebuildKeys.all` as the single `'invalidate-active'` lane.
- `site/src/routes/(app)/templates/[name]/settings/prebuilds/+page.svelte`
  - "Invalidate all active presets" action row with explicit confirmation
    (destructive Confirm / Cancel group, `aria-label`ed, reachable): the
    trigger is disabled without an active version (the server would `409`)
    and while pending; Confirm runs exactly one request
    (`if (invalidateAll.isPending) return;` guard).
  - Projections: pending narrative + loading button; success line counting
    the stamped presets from the response itself with the stamp instant; a
    distinct empty-sweep status (a zero-preset active version succeeded, it
    did not fail); inline error alert stating nothing was stamped (the
    transaction rolled back atomically). `prebuildKeys.all` is invalidated
    only on the committed success path. No client-side drain loop — the copy
    states the reconciler contract instead.

## Route semantics (pinned by tests)

- `200` with `{active_version_id, invalidated_at, preset_ids}` where
  `preset_ids` is every preset of the template's active version, ordered by
  name then id (matching the enumeration routes' ordering), all stamped with
  the single `invalidated_at`.
- Active-version bound: presets of other versions of the same template are
  never stamped nor returned; moving the pointer moves the sweep's target; a
  template without an active version is the pool-write `409`.
- Empty preset set is the successful empty answer (`200`, empty ids, no
  audit rows, no outbox rows — nothing happened to record), mirroring the
  enumeration reads' stance.
- Idempotent: re-running re-stamps to now and returns the same set; audit
  and outbox gain one row pair per stamp per sweep (each committed sweep
  records itself).
- Authorization is exactly the per-preset route's: no grants → `404`
  (foreign org and same-org non-creator alike, existence hidden); org role
  read+update → `200`; explicit `update` deny → `403`; PAT foreign
  allow-list → `404` (intersection loses the creator floor), allow-listed
  PAT → `200`. Denied sweeps stamp nothing and audit nothing.
- Atomic: audit-trigger injection that fails the *second* preset's audit row
  (after the first stamp + audit + outbox were already written) yields a
  `5xx` and leaves zero stamps, zero audit rows, zero outbox rows; removing
  the injection lets the same request commit all of it.
- Draining stays level-triggered: the existing reconciler sweep (step 2a)
  drains members with `created_at < preset_invalidated_at` and refills the
  deficit; claimed members are skipped even when they predate the stamp, and
  post-stamp members are never re-drained. No reconciler, claim, reinit, or
  metrics code changed.

## Tests added (NOT executed — see Verification)

`crates/libredev-server/tests/prebuilds_pg.rs` (real Postgres, existing
`Fix` harness; new helpers `bulk_invalidate`, `outbox_count`,
`preset_invalidated_at`, `seed_version`):

1. `bulk_invalidation_stamps_every_active_version_preset_with_audit_and_outbox`
   — two presets, shared stamp, name-ordered ids, audit and
   `audit_export_outbox` counts and envelope facts, then the reconciler
   drains the affected pool's member (row survives as `discarded`) and
   refills.
2. `bulk_invalidation_is_bound_to_the_active_version` — seeded second
   (inactive) version: stale preset untouched; pointer re-point moves the
   target; `NULL` active version answers the named `409`.
3. `bulk_invalidation_without_presets_is_a_successful_empty_sweep` — `200`,
   empty ids, zero audit, zero outbox.
4. `bulk_invalidation_re_stamps_already_invalidated_presets_idempotently`
   — same set returned twice, instant only moves forward, one drain (not
   two) after the double stamp, then level-triggered settle.
5. `bulk_invalidation_routes_run_through_the_template_authorizer` — the
   full denial/allow/PAT matrix above, with no-stamp/no-audit assertions on
   every denial.
6. `bulk_invalidation_rolls_back_stamps_audit_and_outbox_together` — the
   trigger-injected mid-transaction failure described above (precedent: the
   claim rollback test's `fail_claim_audit` trigger).
7. `bulk_invalidation_drains_and_refills_every_active_pool` — pre-stamp
   warm member in every pool drains and refills in one sweep; a workspace
   claimed *before* the stamp stays `claimed` through every later drain.

`crates/libredev-client/tests/prebuild_invalidation_contracts.rs` (wiremock,
no live system): empty-body POST + full view decode (including `Vec<Id>` and
RFC 3339 instant), the successful empty sweep, the pinned `404`/`403`/`409`
envelopes (409 validation pair decoded), and the cookie/CSRF header shape.

`site/src/lib/api/prebuilds.test.ts` — bulk wire shape: route encoding
(`/templates/tpl%2Fodd/prebuilds/invalidate`), `POST` + CSRF header, empty
sweep, denial envelopes. `site/src/lib/api/queries/prebuilds.test.ts` —
mutation options resolve the template id at call time, refuse before any
request while unresolved, key under `prebuildKeys.all`.
`site/.../settings/prebuilds/route.test.ts` — source-level page contracts:
confirm gate before any post, disabled-without-active-version, pending /
error / empty / success projections, cache invalidation only after the
committed sweep, and the absence of any client-side drain loop.

## Design decisions

- **Active version as selector, not a preset-list body**: the reconciler
  builds only the active version, so a bulk sweep that could stamp
  non-active-version presets would record events nothing drains; the version
  pointer is the only sound selector and it removes id-list drift races.
- **Template-row lock before stamping** (`FOR UPDATE` on `templates`):
  orders concurrent invalidations and republishes on one resource; the bulk
  `UPDATE` re-asserts eligibility per row so statement-level row locks
  serialize against per-preset invalidations without deadlocks (lock order
  is always template → presets).
- **Caller-supplied instant** instead of per-row `now()`: one shared,
  echoed, durable stamp — including for an empty set — so clients can reason
  about "members created after this instant survive".
- **Idempotence by re-stamp** (matching the per-preset route): refusing
  already-stamped presets would leak state through `409`s and break
  at-least-once callers; the level-triggered reconciler turns redundant
  stamps into no-ops.
- **Outbox-enqueued here while the per-preset route is not**: the per-preset
  route predates the export lane's transactional discipline; the bulk lane
  follows the newer claim-transaction precedent (`enqueue_tx` inside the
  same transaction, never the recorder's standalone fallback). Harmonizing
  the per-preset route is deliberately out of scope.
- **Distinct audit kind** (`prebuild_preset_bulk_invalidate`) rather than
  reusing `prebuild_preset_invalidate`: operators must be able to tell a
  one-preset stamp from a fleet-wide sweep; one event per stamped preset
  keeps per-preset history intact.

## Handoffs left (not owned here)

- **OpenAPI surface owner**: register `POST /templates/{template_id}/
  prebuilds/invalidate` and its view in `crates/xtask/src/document.rs` /
  `surface.rs` (and the regenerated `openapi.json` + `site/src/lib/api/
  types.gen.ts`). If a shared `libredev-types` DTO is preferred, promote
  `BulkPresetInvalidationView` (server-local today, exactly like the
  pre-existing `PresetInvalidationView` precedent) and repoint the client
  module and site interface; the wire shape is pinned by the tests above.
- **Audit surface**: the new `prebuild_preset_bulk_invalidate` kind reuses
  the existing `AuditResourceType::Other("prebuild_preset")` resource (no
  new lookup row needed), but if the audit UI lane keys descriptions off
  registered kinds, `bulk_invalidate` needs a copy entry.
- **Metrics/reconciler instrumentation**: untouched on purpose. The sweep
  already emits its drain audits (`prebuild_preset_drain`) and the route
  logs one structured `info` per commit with `preset_count`; a dedicated
  bulk-invalidation counter belongs to the metrics lane.

## Files

- `crates/libredev-server/src/prebuilds/store.rs` (lock + bulk stamp fns)
- `crates/libredev-server/src/prebuilds/handlers.rs` (route, handler, view)
- `crates/libredev-server/tests/prebuilds_pg.rs` (helpers + 7 tests)
- `crates/libredev-client/src/prebuild_invalidation.rs` (new)
- `crates/libredev-client/src/lib.rs` (module registration)
- `crates/libredev-client/tests/prebuild_invalidation_contracts.rs` (new)
- `site/src/lib/api/prebuilds.ts` (+ interface/fn/header)
- `site/src/lib/api/queries/prebuilds.ts` (+ mutation options)
- `site/src/routes/(app)/templates/[name]/settings/prebuilds/+page.svelte`
  (+ confirmed action with projections)
- `site/src/lib/api/prebuilds.test.ts` (+ wire-shape tests)
- `site/src/lib/api/queries/prebuilds.test.ts` (new)
- `site/src/routes/(app)/templates/[name]/settings/prebuilds/route.test.ts`
  (new)

## Verification

**All tests above were written, not executed** — this lane is write-only by
constraint (no builds, compiles, or test runs). Before merge, the surface
owner should run, at minimum:

- `cargo test -p libredev-server --test prebuilds_pg` (Postgres-backed;
  skips gracefully when unavailable) and `cargo clippy` on
  `libredev-server` / `libredev-client`
- `cargo test -p libredev-client --test prebuild_invalidation_contracts`
- `pnpm -C site test` (the three site test files)
- The trigger-injected rollback test (server test 6) is the one to watch: it
  asserts the `5xx` body surfaces the injected `RAISE` message, matching the
  claim rollback precedent; if the error mapping is ever softened to a
  generic envelope, adjust that assertion deliberately, not silently.
