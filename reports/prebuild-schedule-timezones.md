# Prebuild schedule timezone correctness

## What changed

- `crates/libredev-server/src/prebuilds/cron.rs`
  - Replaced textual timezone-shape acceptance with `chrono_tz::Tz` parsing.
  - Added zoned cron matching and a shared `ScheduleWindow` evaluation result.
  - Empty stored zones retain the legacy UTC default. Empty cron remains always
    open, but its stored zone is still validated.
  - Invalid cron keeps the pre-existing open-window fallback. Invalid timezones
    are a separate, fail-closed result and never evaluate as UTC.
- `crates/libredev-server/src/prebuilds/handlers.rs`
  - Pool writes now reject names not present in the `chrono-tz` IANA database
    and store the canonical `Tz::name()` string. Numeric offsets such as
    `+02:00` and `UTC+02:00` are rejected; `Etc/GMT+2` is supported with its
    normal IANA sign semantics.
  - The existing `schedule_timezone` DTO and all routes are unchanged.
  - Pool status responses use the same zoned evaluation as reconciliation.
    An invalid stored zone reports the existing `validation_failed` health and
    `in_window: false`, even before the next sweep.
- `crates/libredev-server/src/prebuilds/reconciler.rs`
  - Invalid stored zones persist `validation_failed`, emit an audit event when
    the state is first entered, and select zero candidates. Normal
    out-of-window trimming retires ready members while in-flight builds are
    left to finish; claimed members are not touched. There is no UTC fallback.
  - Candidate selection uses the configured zone; invalid cron retains the
    static desired-count fallback.
- `site/src/lib/prebuild-schedule.ts` and the prebuild settings page
  - Display the effective stored IANA zone for healthy scheduled pools.
  - Display invalid/degraded messages for corrupt stored zones and
    validation-failed pools instead of presenting the supplied zone as effective.
  - Document UTC defaulting and DST behavior in the form.
- Tests added in the Rust modules, `site/src/lib/prebuild-schedule.test.ts`, and
  `site/src/routes/(app)/templates/[name]/settings/prebuilds/route.test.ts`.
  `site/src/lib/api/prebuilds.ts` only had its wire-contract comment updated.

## Exact scheduling semantics

- Cron fields are evaluated after converting the current UTC instant into the
  configured IANA zone. For example, `0 9 * * *` in `Europe/Amsterdam` matches
  08:00 UTC on 2026-12-21 (09:00 local), not 09:00 UTC.
- Matching remains minute-resolution: seconds and nanoseconds do not prevent a
  match. Overlap selection still compares the exact instant, so only the first
  repeated occurrence is accepted.
- Fixed offset zones use IANA rules: `Etc/GMT+2` is UTC-02:00, so `0 9 * * *`
  matches 11:00 UTC.
- DST spring-forward gaps are skipped. A local time that does not exist has no
  matching instant and is not shifted to another local time. In
  `Europe/Amsterdam`, `30 2 * * *` does not match on 2026-03-29; it matches
  normally again on 2026-03-30.
- DST fall-back ambiguity uses the first occurrence only, matching
  `workspaces/schedule_policy.rs`. For `Europe/Amsterdam` on 2026-10-25, local
  02:30 at 00:30 UTC matches; the repeated local 02:30 at 01:30 UTC does not.
- An invalid stored zone produces `validation_failed`, a closed window, and no
  new candidates. It is not silently treated as UTC.

## Files

- `crates/libredev-server/src/prebuilds/cron.rs`
- `crates/libredev-server/src/prebuilds/reconciler.rs`
- `crates/libredev-server/src/prebuilds/handlers.rs`
- `site/src/lib/prebuild-schedule.ts`
- `site/src/lib/prebuild-schedule.test.ts`
- `site/src/lib/api/prebuilds.ts` (comment only)
- `site/src/routes/(app)/templates/[name]/settings/prebuilds/+page.svelte`
- `site/src/routes/(app)/templates/[name]/settings/prebuilds/route.test.ts`
- `reports/prebuild-schedule-timezones.md`

No generated files, OpenAPI surface, scheduler/notification lanes, workspace
scheduling policy, or unrelated authorization/claim implementation files were
changed. The scoped `handlers.rs` edits are pool validation/status code and its
tests.

## Checks

- Focused Rust cron tests:
  `cargo test -p libredev-server prebuilds::cron::tests --lib` — **9 passed**.
- Focused Rust reconciler tests:
  `cargo test -p libredev-server prebuilds::reconciler::tests --lib` — **3 passed**.
- Focused Rust handler tests:
  `cargo test -p libredev-server prebuilds::handlers::tests --lib` — **2 passed**.
- Final combined prebuild module run:
  `cargo test -p libredev-server prebuilds:: --lib` — **19 passed**.
- An isolated cron-module harness also passed **9 tests** during verification.
- Focused site tests:
  `pnpm --dir site exec vitest run src/lib/prebuild-schedule.test.ts src/lib/api/prebuilds.test.ts 'src/routes/(app)/templates/[name]/settings/prebuilds/route.test.ts'`
  — **3 files, 16 tests passed**.
- `pnpm --dir site check` — **0 errors**; warnings are deprecation warnings in
  existing Svelte patterns (including the page's existing `{@const}` pattern).
- `rustfmt --edition 2024 --check` on the three scoped Rust files — passed.
- Prettier check on the scoped site files — passed.
- `git diff --check` — passed.
- The final focused cron, reconciler, handler, and combined prebuild runs above
  passed. Workspace builds emit unrelated existing warnings; no scoped test
  failure remains.
