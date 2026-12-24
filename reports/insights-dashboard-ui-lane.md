# Insights dashboard UI lane

## Implementation

- Replaced the monitoring placeholder with panels for the existing deployment usage, DAU, user activity, connection latency, template insights, and user status count reports.
- Added UTC start/end date controls plus optional organization and comma-separated template filters. Filters are included in query keys; DAU, usage, and status requests deliberately omit template filters because those routes do not accept them.
- Added reusable accessible report-panel states for loading, request errors, empty results, loaded data, and permission denials. Loaded data remains visible during a refresh error.
- Administrative usage/DAU panels use `deployment_config/read`; status counts use `user/read` for site-wide requests. Organization-scoped status requests remain server-authoritative so an organization-level grant is not suppressed by a global check. Template reports retain the server's per-template read scoping and surface 403 responses as permission states.
- Added the user-activity query and panel to the template detail insights page. Existing template report and latency sections, their 30-day window, and their compatible query keys remain in place. Activity now participates in loading/error/empty/ready view-state selection.
- Added shared insights cache invalidation for refresh and retry actions. No client-side aggregation engine was introduced; tables and summaries render the existing API responses.

## Files changed

### Routes

- `site/src/routes/(app)/monitoring/+page.svelte`
- `site/src/routes/(app)/monitoring/route.test.ts` (new)
- `site/src/routes/(app)/templates/[name]/insights/+page.svelte`
- `site/src/routes/(app)/templates/[name]/insights/route.test.ts` (new)

### Site API and queries

- `site/src/lib/api/insights.ts`
- `site/src/lib/api/insights.test.ts`
- `site/src/lib/api/queries/insights.ts`
- `site/src/lib/api/queries/insights.test.ts` (new)

### UI state and tests

- `site/src/lib/components/insights-report-panel.svelte` (new)
- `site/src/lib/components/insights-report-panel.test.ts` (new)
- `site/src/lib/insights-dashboard.ts` (new)
- `site/src/lib/insights-dashboard.test.ts` (new)
- `site/src/lib/template-insights.ts`
- `site/src/lib/template-insights.test.ts`

### Lane report

- `reports/insights-dashboard-ui-lane.md` (new)

## Test coverage written (not executed)

- All six report query factories, request delegation, window/filter-aware keys, detail-template scoping, permission-enabled flags, and shared invalidation.
- API wire contracts for user activity and the usage `offset`/`width_days` adaptation, alongside existing DAU, latency, template, and status coverage.
- Rolling and custom UTC windows, invalid/reversed/overlong ranges, organization/template filters, and stale-filter removal.
- Empty versus data behavior for usage, DAUs, activity, latency, template insights, and status counts.
- Loading, error, empty, and data panel states for every report family, plus refresh-error, explicit permission, and API 403 states.
- Template detail activity loading/error/ready behavior and route-level wiring for both pages.

## Validation

**Validation is still required.** Per the write-only lane restriction, no build, compile, formatter, test, lint, or type-check command was executed. The new and updated Vitest suites have not been run. Run the site's normal formatting, `svelte-check`, ESLint, and Vitest validation before merging.

No server aggregation code, Rust client/types modules or registrations, generated files, OpenAPI surface, or CLI files were edited.

## Addendum — NULL end-user attribution tolerance (0054 handoff, write-only)

### Implementation

- `site/src/lib/api/insights.ts` widened its per-user wire mirror to
  `user_id: string | null`, `username: string | null`,
  `avatar_url: string | null` for `UserActivity`/`UserLatency`, matching
  the `Option` DTOs in `crates/libredev-types/src/insights.rs` (documented
  as: null = unknown end user, never a workspace-owner stand-in).
- `site/src/lib/insights-dashboard.ts` now owns one honest NULL-user
  vocabulary: `UNKNOWN_INSIGHTS_USER_LABEL` ("Unknown user"),
  `UNKNOWN_INSIGHTS_USER_NOTE` (subtitle stating absent attribution
  instead of an id), `UNKNOWN_INSIGHTS_VISIBILITY_NOTE` (auditor/site-only
  disclosure), and helpers `isUnknownInsightsUser`, `insightsUserLabel`,
  `insightsUserKey` (collision-free non-null `#each` key for multiple
  unknown rows), and `hasUnknownInsightsUsers`. The explicit bucket is
  used only where report semantics allow per-user rows
  (`user-activity`/`user-latency`); count-style reports (usage
  `active_user_count`, DAU, template `active_users`) gain no bucket —
  `COUNT DISTINCT` skipping NULL is the honest server-side answer.
- `insights-report-panel.svelte` gained a `notice` prop rendered only in
  the data state, so an unknown-row disclosure never appears over
  loading/error/empty/permission views.
- Monitoring and template-detail insights pages render both per-user
  tables through the helpers (label, honest subtitle, stable keys) and
  surface the auditor-only notice when a report contains unknown rows.
  No path interpolates `user.username`/`user.user_id` without an
  attribution check; nothing falls back to owner identity.

### Tests written (NOT executed)

- `insights-dashboard.test.ts`: NULL vs named classification, unknown
  label/subtitle, attribution-decides labeling, stable collision-free row
  keys, unknown-bucket seconds preserved as server-recorded (not merged,
  not dropped), unknown-only reports count as data, empty reports stay
  empty, and filter/query-window stability independent of report
  attribution.
- `api/insights.test.ts`: `user-activity` response passes
  `user_id`/`username`/`avatar_url` nulls through unchanged.
- `insights-report-panel.test.ts`: notice shows only in the data state.
- Route tests for both pages: honest unknown rendering contracts
  (helper-driven tables, notices present, no raw `{user.username}`
  interpolation).
- Rust side (types/client `insights.rs`, also not executed): mixed
  named/unknown activity + latency round-trips with explicit nulls,
  key-absent rows decoding as unknown, unknown bucket keeping its own
  seconds, and request queries free of attribution parameters.

### Site-mirror compatibility note (connection-log DTO lane)

The connection-log DTO compatibility lane's out-of-assignment site edits
were reviewed and **are consistent** with this handoff's story; they were
kept as-is:

- `api/connection-log.ts` models `user_id: string | null` with the same
  required-nullable spelling this lane used in `api/insights.ts`
  (both servers always send the key; `destination?: string | null` is
  optional because legacy rows omit it — insights rows carry no
  destination, so there is nothing to mirror there).
- Its "passes unknown users and optional destinations through as explicit
  nulls" API test matches this lane's NULL pass-through test.
- Cursor/page semantics (`next_cursor` replay, `total`/`count_cap`) are
  untouched by attribution and irrelevant to the unpaged insights reports.
- Rust `connectionlog::ConnectionLogView` (`user_id: Option<Uuid>`,
  `destination: Option<String>`, `#[serde(default)]` tolerant decode,
  explicit-null serialization) is the exact pattern this lane applied to
  the insights DTOs.

Remaining mismatch (connection-log lane's page, **not** in this lane's
ownership): `routes/(app)/monitoring/connection-log/+page.svelte` renders
any null `username` as "Deleted user". Post-0054, null username is
ambiguous — `user_id === null` means unknown end user (auditor-only),
while a set `user_id` with a null username means the user row is
gone/deleted. That page should branch on `user_id` and reuse the
"Unknown user" vocabulary (the shared helpers in `insights-dashboard.ts`
are the natural export point) so both surfaces tell one story.

### Validation still required

No build, type-check, lint, or test command was run for any of the above
(write-only mandate). Required before merge: site `format`/`svelte-check`/
ESLint/Vitest, and `cargo test -p libredev-types -p libredev-client` plus
workspace clippy for the Rust DTO/test additions. Server aggregation
(`backfill/insights/reports.rs` still inner-joins `users`, so NULL groups
are dropped today) remains the separate lane that must start producing
unknown rows for the bucket to appear.

## Addendum — server aggregation has landed; buckets will appear (2026-12-23)

The separate aggregation lane is now done (see
`reports/insights-null-aggregation.md`), so this lane's `Unknown user`
vocabulary finally has a producer:

- `backfill/insights/reports.rs` now groups NULL-tolerantly
  (`LEFT JOIN users`): 0054 unknown end users are emitted as an explicit
  `user_id: null` row (null `username`/`avatar_url`) that keeps its own
  recorded totals — matching `isUnknownInsightsUser`,
  `insightsUserLabel`/`insightsUserKey`, and the "unknown bucket keeps its
  server seconds" tests written above. The server emits **one** unknown
  bucket per report, so `insightsUserKey`'s collision-freedom stays
  belt-and-braces rather than load-bearing.
- The auditor/site-only disclosure this lane renders matches the now
  enforced server boundary: the bucket is only emitted for `audit_log/read`
  holders (site-wide, or org-scoped for org-pinned reports); plain members
  receive exactly the pre-0054 named-row set, so their panels keep showing
  no unknown rows and the disclosure stays hidden.
- Count-style posture is unchanged from this lane's assumption: usage
  `active_user_count`, DAU, and template `active_users` still skip NULL
  (`COUNT DISTINCT`), so no count panel gains a bucket.
- No Svelte file, site helper, or query in this lane's surface was edited
  by the aggregation lane; its contract tests (`backfill_api` BF-09..
  BF-11) are written but not yet executed — until that lane's validation
  passes, treat the live emission as unverified.

## Addendum — connection-log label reconciliation (2026-12-23)

- The remaining connection-log mismatch noted above is resolved in
  `site/src/routes/(app)/monitoring/connection-log/+page.svelte`: `user_id ===
  null` renders the shared `UNKNOWN_INSIGHTS_USER_LABEL` and
  `UNKNOWN_INSIGHTS_USER_NOTE`, whereas a non-null attributed user whose
  username is absent still renders "Deleted user". The page references the
  insights vocabulary rather than defining a competing label or changing the
  completed insights DTO/client modules.
- Directly related connection-log route, API, pager, and display-helper tests
  were added for unknown versus named/deleted attribution, legacy rows without
  attribution or an optional destination, auditor/member visibility posture,
  destination redaction, and label/current-page/paging stability. These tests
  were written under the write-only restriction and **were not executed**.
- Optional destination, cursor/page envelopes (`next_cursor`, `total`, and
  `count_cap`), server-enforced unknown-row visibility, and existing native
  form/control behavior remain intact. No server store/writer/terminal module,
  migration, generated file, OpenAPI surface/inventory, or insights DTO/client
  module was edited.
- **Validation is still required.** No build, type-check, formatter, linter, or
  test command was run for this addendum. Run the site's normal format,
  `svelte-check`, ESLint, and connection-log route/API/lib Vitest validation
  before merge; retain the separate Rust DTO/client and server integration
  validation described above.
