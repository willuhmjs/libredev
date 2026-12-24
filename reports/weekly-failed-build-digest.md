# Weekly failed-workspace-build digest (template administrators)

Date: 2026-12-23
Status: implemented; **validation not yet run** (see Validation handoff).

## Goal

Give template administrators a bounded weekly digest of failed workspace
builds for the templates they may administer — as a SEPARATE HA-elected
digest worker, not another immediate lifecycle event. The existing immediate
`workspace-build-failed` notification (owner-targeted, per-failure) is
completely unchanged; this lane only adds the periodic `weekly-failed-build-
digest` kind on top of the same durable ledger/inbox machinery.

## Migration prefix: 0056 → 0057 renumber (collision record)

- This migration first landed as `0056_weekly_failed_build_digest.sql`
  (21:22:15) after a read-only chain audit reported 0056 free.
- Collision: `0056_agent_resource_samples.sql` (resource-statistics lane)
  landed at 21:21:55 with an explicit 0056 claim + steward handoff, so both
  lanes briefly held prefix 0056 and the chain was invalid (duplicate
  version = migration runner hard error).
- Adjudication (first-claimer rule): resource statistics keeps **0056**
  (earlier mtime + explicit claim + handoff). This lane renumbered to
  **`0057_weekly_failed_build_digest.sql`** (21:24:05). The rename changed
  only the file name and header/comment prefix references — no table,
  constraint, index, seed row, or stable template UUID changed. The retained
  0056 file was not touched.
- Post-renumber chain audit (final): **58 files, prefixes `0001`–`0058`
  unique and contiguous, zero duplicates.** `0058_user_dotfiles.sql`
  legitimately claimed 0058 off this lane's handoff note.
  **Next free prefix: 0059.** Handoff is also recorded in
  `reports/migration-coordination.md`.

## Design

### Durable last-generated state (0057)

`weekly_failed_build_digest_state` — one row per tracked template:
`template_id` PK, `window_start`/`last_generated_at` (both NULL until the
first digest for the template commits), `failed_builds`, `generated_by`,
`fencing_token`, `updated_at`, CHECK constraints pinning the window
invariant, and a partial index on the never-generated set. The cadence
anchor `last_generated_at` advances in the **same transaction** that writes
the digest inbox rows (the autostop-reminder ledger posture), so a crashed
or partitioned leader can never duplicate a delivered window: replays
re-read the committed anchor under `FOR UPDATE`, re-check cadence, and skip.

The 0057 file also seeds the `weekly-failed-build-digest` row in
`notification_templates` (stable UUID
`bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb`, `Workspace Events` group,
inbox-only, enabled by default) — the 0035/0051 catalog posture. **No new
management route**: the generic catalog and preference surfaces carry the
kind; the manual Down mirror is documented in the header and covered by a
down/reapply test.

### HA-elected worker (`crates/libredev-server/src/notify/report.rs`)

One background task per replica (registered in `boot.rs` next to the
dispatcher, riding the dispatcher's shutdown watch as a second subscriber).
Generation runs only while the replica holds
`LockSection::Leader("weekly-failed-build-digest")` via the existing
`LeaderHandle` election — no libredev-db edit was needed. An hourly sweep
tick only *asks* the durable ledger; the weekly per-template anchor, not the
clock, decides delivery (a lost term costs at most one skipped tick).
First-run windows clamp to `(now − 7d, now]` so booting never floods
history.

Per generation, in ONE transaction: claim the state row (`INSERT ... ON
CONFLICT DO NOTHING` + `SELECT ... FOR UPDATE`), re-check cadence, build the
projection, write every recipient's inbox row through
`store::insert_inbox_in_tx`, then advance the anchor. All-or-nothing; empty
windows roll back the claim so the ledger holds only tracked templates.

### Per-template statistics + bounded projection

Exact window totals (`failed_builds`, `workspaces_affected`) plus
per-version failure counts ordered by count. Failure details are bounded at
**10 per template version** (`WEEKLY_FAILED_BUILD_DIGEST_MAX_FAILURES_PER_VERSION`
in `libredev-types`, newest first); totals stay exact and `truncated` + an
explicit omission line keep the bound honest. Failed-build truth comes from
`workspace_builds ⋈ provisioner_jobs` where the generated `status` column
reads `failed`, windowed on `completed_at`, attributed via
`template_versions`.

### Organization-correct recipients

Candidates: the template organization's active, non-system users, the
template creator, and deployment site owners (the `SITE_ROLE_SENTINEL`
owner-role idiom). Every candidate must pass the **existing** template
`update` authorization — the same engine seam `templates::control` uses
(`Authz::resolve_user` + creator-owner floor grant + `evaluate(Action::Update)`
on the template resource with its org and ACL facts). Read-only members,
foreign-org principals, system users, and non-active users never receive;
ACL `update` shares do. No authorization core was modified.

### Preference and pause gates

`store::direct_delivery_state` runs per recipient before its row is written.
A digest is time-bound, so a closed gate **skips** (never queues to stale) —
the autostop-reminder posture. A skipped window is still consumed by the
anchor; resuming the notifier does not replay it.

## Wire / surface

- `libredev-types/src/notifications.rs`: `WEEKLY_FAILED_BUILD_DIGEST_KIND`,
  the bound const, and `WeeklyFailedBuildDigest`/`DigestVersionFailures`/
  `DigestBuildFailure` DTOs (the bounded ledger `payload` shape). No routes
  register them; no OpenAPI surface change.
- `libredev-client/src/notifications.rs`: digest convenience methods that
  only compose existing routes (`GET /notifications/templates`,
  `GET|PUT /users/{user}/notifications/preferences`); pre-0057 deployments
  read as "no digest" and the opt-in refuses locally rather than writing a
  stray preference.
- Site: `site/src/lib/weekly-digest.ts` (+ `.test.ts`) parses the
  deterministic digest body (mirror of `render_digest_content`), derives
  preference state through `isNotificationDisabled`, and falls back to raw
  text when lines drift; `notifications/+page.svelte` gains a digest detail
  expansion and an on/off preference section over the existing generic
  preference mutation.
- `notify/mod.rs` registers the module + kind row; `boot.rs` registers the
  worker (reported: boot.rs was edited — a minimal push of the digest task
  next to the dispatcher).

## Files

- `crates/libredev-db/migrations/0057_weekly_failed_build_digest.sql` (renamed from 0056)
- `crates/libredev-server/src/notify/report.rs` (new worker)
- `crates/libredev-server/src/notify/mod.rs` (module + exports + kind table row)
- `crates/libredev-server/src/boot.rs` (worker registration, minimal)
- `crates/libredev-server/tests/notify_digest_pg.rs` (new pg suite)
- `crates/libredev-types/src/notifications.rs` (kind, bound, DTOs, serde tests)
- `crates/libredev-client/src/notifications.rs` (digest methods + wiremock tests)
- `site/src/lib/weekly-digest.ts`, `site/src/lib/weekly-digest.test.ts`
- `site/src/routes/(app)/notifications/+page.svelte`
- `reports/weekly-failed-build-digest.md`, `reports/migration-coordination.md`

Immediate `workspace-build-failed` behavior, the dispatcher loop,
authorization core, generated files, and the OpenAPI inventory were not
touched.

## Validation handoff — NOT yet run (write-only wave)

No build, migration, or test command was executed in this session. Still
required before merge:

1. `cargo fmt` + `cargo clippy` on `libredev-types`, `libredev-client`,
   `libredev-server`.
2. `cargo test -p libredev-db` (full fresh chain incl. 0057; the duplicate
   0056 is gone, so the runner's duplicate-version guard should pass).
3. `cargo test -p libredev-server --test notify_digest_pg` (11 pg tests:
   first-run window, cadence reopen/anchor exclusivity, empty-window
   no-claim, race single-delivery, HA election exclusivity + takeover,
   per-version stats + 10-failure bound, RBAC recipients (org updater, ACL
   share, read-only/foreign/system/inactive exclusions, site owner),
   preference/pause skip-not-queue, leader-restart idempotence, 0057
   down-mirror + reapply).
4. `cargo test -p libredev-client notifications` and types unit tests.
5. Site: `pnpm vitest run src/lib/weekly-digest.test.ts` + site check/lint.
6. `bash crates/libredev-db/migrations/validate.sh` + chain re-audit
   (currently `0001`–`0058` contiguous, next free `0059`).
