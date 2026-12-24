# Lifecycle automation notifications lane

Date: 2026-12-23

Closes the three lifecycle gaps: the inert autostop-reminder columns are
live end to end, template deprecation notifies live-workspace owners when a
non-empty reason is newly applied, and the scheduler's automatic transitions
(upgrade, dormancy) notify owners post-commit with an explicit automation
actor.

## What changed (owned files only)

### Autostop reminder (`templates.autostop_warn_ms` + `workspace_builds.notified_autostop_deadline`)

- `libredev-types/src/templates.rs`: `autostop_warn_ms` on
  `Template`/`CreateTemplateRequest`/`UpdateTemplateRequest`
  (`Option<i64>`, `skip_serializing_if`, `required` annotations mirroring
  `default_ttl_ms`); wire test pins the field.
- `templates/store.rs` + `templates/handlers.rs`: `TemplateRecord` /
  `NewTemplate` / `TemplatePatch` plumbing, INSERT/COALESCE columns,
  negative-value validation, `DEFAULT_TEMPLATE_AUTOSTOP_WARN_MS = 0`.
- `templates/lifecycle.rs`: validation, snapshot/audit diff
  (`with_template_ttl_diff` now covers both TTL knobs).
- `scheduler/rules.rs`: `TemplateSchedule::autostop_warn_lead`,
  `LatestBuild::autostop_deadline_notified`, `ScheduledAction::WarnAutostop`
  (label `warn-autostop`). Lead-window arm sits after the due-autostop stop,
  respects `lock_autostop`/dormant/active-job guards, and fires only when the
  ledger does not already equal the effective (cap-clamped) deadline — so
  activity that moves the deadline both suppresses and re-arms.
- `scheduler/runner.rs`: reminder disjunct in `CANDIDATES_SQL`
  (`GREATEST(t.autostop_warn_ms, COALESCE($4, 0))` window against
  `LEAST(deadline, max_deadline)`, superset-safe);
  `SNAPSHOT_SQL` carries `t.autostop_warn_ms` + the ledger;
  `WorkspaceActions::warn_autostop` runs inside the claim transaction;
  `Scheduler::with_autostop_warning` is the deployment fallback knob
  (default `None` = template-column-only; boot intentionally unwired, same
  posture as `with_dormancy_warning` pending the `libredev-config` handoff).
- `notify/service.rs`: `record_autostop_reminder(pool, tx, workspace_id,
  deadline)` gates on preferences first, then stamps the ledger with
  `IS DISTINCT FROM` (race-safe at-most-once; a gated or losing writer
  consumes nothing) and writes the inbox row in the same transaction.
  Dedupe key = once-per-day base + `/{deadline rfc3339}` so a same-day bump
  re-notifies while a replay does not.
- `notify/store.rs`: `insert_inbox_in_tx` exposed for callers stamping their
  own ledger; wake rides the claim transaction's commit.

### Template deprecation fan-out

- `templates/lifecycle.rs` `update_template`: post-commit hook fires only on
  `!after.deprecated_reason.is_empty() && before.deprecated_reason != after.deprecated_reason`.
- `notify/service::record_template_deprecated`: one row per DISTINCT owner of
  live non-prebuild workspaces, per-owner preference/pause gates, daily
  ledger dedupe; the reason text is deliberately never rendered into the copy.

### Scheduler automatic-transition notifications

- `scheduler/runner.rs`: `enqueue_schedule_build` now surfaces
  `VersionSource::AutomaticUpgrade` (`StartOutcome.automatic_upgrade`);
  `process_one` records `NotifyEvent::AutomaticUpgrade` and
  `NotifyEvent::DormantAutomatic` post-commit, best-effort. The explicit
  HTTP path (`workspaces/dormant.rs`, `workspace-dormant`) is untouched, and
  the automatic copy names no person (`actor: "schedule"` / `"schedules"`).

### Seeds

- `libredev-db/migrations/0051_lifecycle_notification_kinds.sql`:
  `autostop-reminder`, `template-deprecated`, `workspace-auto-upgraded`,
  `workspace-dormant-automatic` (stable UUIDs `7777…`/`8888…`/`9999…`/`aaaa…`,
  inbox-only, enabled by default, 0037 posture). Migration 0051 claimed;
  next free prefix is 0052.

## Verification (stable, all green at report time)

- `cargo check -p libredev-server --lib` — clean (7 pre-existing warnings,
  none from this lane).
- `cargo test -p libredev-server --lib scheduler::` — 34 passed (includes
  new lead-window/per-deadline/guard/priority unit tests).
- `cargo test -p libredev-server --lib -- templates:: notify::` — 82 passed.
- `cargo test -p libredev-server --test scheduler_pg` — 16 passed, including
  `autostop_reminder_fires_once_per_deadline_and_rearms_on_bump` and
  `autostop_reminder_gated_by_preference_consumes_nothing`, plus new
  `workspace-dormant-automatic` / `workspace-auto-upgraded` inbox assertions
  on the existing dormancy and upgrade sweeps.
- `cargo test -p libredev-server --test templates_lifecycle_pg` — 14 passed.
- `cargo test -p libredev-db` (incl. migrations suite, 19) — green with 0051.
- `cargo test -p libredev-types` — green (strict wire body pins
  `autostop_warn_ms`).
- rustfmt clean on every lane-owned file.

Wrote (compiles pending tree, blocked externally — see below):
`tests/notify_pg.rs::template_deprecation_fanout_dedupes_and_respects_preferences`
(fan-out distinctness, deleted/prebuild exclusion, preference gate before
delivery, same-day idempotency, opt-back-in catch-up).

## External blockers at report time (not lane files)

1. `crates/libredev-agent/src/lib.rs:929` — missing `PathBuf` import
   (E0425/E0433), agent-runtime lane. Currently blocks every
   `libredev-server` test target (dev-dep chain), which is why the new
   `notify_pg` test is written but unrun; rerun
   `cargo test -p libredev-server --test notify_pg template_deprecation`
   once agent compiles.
2. (Resolved mid-lane) `external_auth::AgentCredentialRequest` visibility,
   coder-agents lane — self-healed before this report.

## Exact handoffs

- Regenerate `openapi.json` and `site/src/lib/api/types.gen.ts` (adds
  `autostop_warn_ms` to `Template`/`CreateTemplateRequest`/
  `UpdateTemplateRequest`); regenerate `libredev-client` endpoints from the
  same surface.
- Config handoff: a `schedules_autostop_warn_lead` knob (if wanted) wires to
  `Scheduler::with_autostop_warning` beside the existing
  `with_dormancy_warning` constructor seam; zero/unset keeps the
  template-column-only behavior that is deployed today.
- Site: the template settings form exposes no lifecycle gate inputs at all
  today (`default_ttl_ms` has none either), so `autostop_warn_ms` gets no UI
  until that surface and the regen land; server-side validation
  (non-negative) is the authoritative gate in the meantime.
