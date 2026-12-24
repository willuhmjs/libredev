# Deployment quiet-hours administration UI

Date: 2026-12-23

## Implemented

- Added an independent **Deployment quiet hours** card to the System page. It uses the existing
  `GET/PUT /deployment/quiet-hours` client and TanStack Svelte Query.
- Added labelled five-field cron and IANA timezone inputs. The form splits an existing `CRON_TZ=`
  prefix into the timezone field and writes a normalized `CRON_TZ=<zone> minute hour * * *` schedule
  on save. An empty cron clears the deployment default.
- Added an accessible `allow_custom` switch. Both the schedule and the switch are sent in one
  full-replace PUT, including an explicit `allow_custom: false`.
- Added client-side daily-cron validation (single minute/hour values and `* * *` date fields) and
  IANA timezone validation. Numeric offsets and malformed zones are rejected before a request; the
  server remains authoritative.
- Added deployment-update permission hints and read-only controls when the deployment update
  authorization check is denied or cannot be confirmed.
- Added loading, retryable error, empty-response, empty-schedule, saving, saved, validation, and save
  failure states with status/alert roles and associated form help.
- Corrected the hand-written PUT wrapper to send the server's `{ schedule, allow_custom }` request
  shape rather than the GET response's `raw_schedule` field.
- Successful saves invalidate both the deployment quiet-hours query and the workspace query family,
  whose per-user quiet-hours views depend on these deployment settings. Failed saves do not
  invalidate or report success.

## Files changed

- `site/src/routes/(app)/system/+page.svelte` — mounts the independent administration card.
- `site/src/lib/api/workspaces.ts` — adds the typed PUT request and corrects its wire body.
- `site/src/lib/api/queries/meta.ts` — adds quiet-hours query/mutation options, cache keys, and
  dependent-query invalidation.
- `site/src/lib/deployment-quiet-hours.ts` — form parsing, cron/IANA validation, exact update
  construction, and save/invalidation sequencing.
- `site/src/lib/components/deployment-quiet-hours.svelte` — query, permission, mutation, and card
  states.
- `site/src/lib/components/deployment-quiet-hours-form.svelte` — accessible editable/read-only form.
- `site/src/lib/api/workspaces.test.ts` — exact GET/PUT request, CSRF, toggle, empty-default, and
  save-denial coverage.
- `site/src/lib/api/queries/meta.test.ts` — query identity and cache-invalidation coverage.
- `site/src/lib/deployment-quiet-hours.test.ts` — default edits, `allow_custom` toggles, invalid
  zones/cron, and save/invalidation sequencing coverage.
- `site/src/lib/components/deployment-quiet-hours-form.test.ts` — accessible labels, switch,
  read-only controls, empty/saving/saved/error markup coverage.
- `site/src/lib/components/deployment-quiet-hours.test.ts` — loading, error, empty, loaded, and
  read-only card coverage.
- `reports/deployment-quiet-hours-ui.md` — this report.

No server code, generated files, OpenAPI surface, Rust client/types modules, or CLI files were
changed.

## Validation still required

This was a write-only implementation pass. **No build, compile, test, formatting, or lint commands
were executed.** The new and modified tests still need to be run, along with Svelte/TypeScript and
formatting checks, before this lane is considered validated.
