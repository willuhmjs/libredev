# Agent Firewall lane — shared-file touches

Versioned Agent Firewall (spec 15 governed design): organization-scoped
policy with immutable published versions, agent enforcement + decision
reporting, lazily created network sessions, sequence-cursor decision reads
with owner/auditor RBAC, and (in progress) the Svelte network-decision
timeline. The legacy `agent_firewall_rules` table is an unused schema stub;
nothing in this lane reads or writes it.

## Files owned by this lane (new)

- `crates/libredev-db/migrations/0032_agent_firewall_policy.sql` —
  (finalized by the migration steward from the drafted `0029` prefix; the
  sequence is dense and unique now)
  `agent_firewall_policies` (live row per org),
  `agent_firewall_policy_versions` (immutable history, rules jsonb),
  `agent_network_sessions`, `agent_network_decisions` (bigserial
  `sequence_number` cursor; `UNIQUE (session_id, client_sequence_number)`
  replay dedup).
- `crates/libredev-server/src/firewall/` — `mod.rs`, `policy.rs` (rule
  validation/normalization + views + unit tests), `store.rs` (SQL),
  `handlers.rs` (routes + ingestion/redaction/RBAC + unit tests).
- `crates/libredev-server/tests/firewall_pg.rs` — 5 pg tests: validation +
  versioning, policy RBAC + cross-tenant, agent pull/ingest (lazy session,
  replay idempotency, redaction canary, deny-side rule stripping, owner
  attribution), ingest guards (batch cap, bad session id, stolen session,
  clock skew clamp), cursor pagination + owner/auditor scope.
- Site network-decision timeline (landed 2026-12-23):
  - `site/src/lib/api/firewall.ts` (+ `firewall.test.ts`) — wire DTOs and
    reads for policy, versions, sessions, and both decision-page twins with
    `after`/`limit`/`decision`/`agent_id` encoding.
  - `site/src/lib/api/queries/firewall.ts` — organization-keyed query
    factories for policy/versions/sessions (`retry: 0`; the decision trail is
    cursor-appended, not query-cached).
  - `site/src/lib/firewall-timeline.ts` (+ `.test.ts`) — pure cursor
    reducer (append/dedup/rewind-refusal/cap), filter parsing,
    render-time credential redaction, RBAC copy translation.
  - `site/src/lib/components/network-decision-timeline.svelte`
    (+ `.test.ts`) — presentational timeline (badges, rule attribution,
    empty/loading/error/truncated states, filter chips, Load-newer).
  - `site/src/routes/(app)/audit/network/+page.svelte` (+ `route.test.ts`)
    — organization trail with policy-context panel (gated on
    `agent_firewall/read`, publish-history disclosure, audit-log links),
    owner/auditor posture copy, `?decision=`/`?agent_id=` deep links.
- Planned, not yet written: agent-side
  `crates/libredev-agent/src/firewall.rs` (DecisionEngine + reporter) and
  `AgentApi::firewall_rules()/report_firewall_logs()` defaults — owned by
  the separate agent-enforcement lane per current instructions.

## Shared files touched (coordinate before editing)

- `crates/libredev-agent-api/src/lib.rs` — firewall wire DTOs
  (`FirewallRule`, `FirewallRulesResponse`, `FirewallLogsRequest`,
  `FirewallDecisionLog`, enums, `MAX_FIREWALL_LOGS_PER_BATCH`) plus the pure
  evaluation core (`Cidr`, `evaluate_firewall`, `rule_matches`) shared by
  server validation and agent enforcement.
- `crates/libredev-server/src/lib.rs` — `pub mod firewall;`.
- `crates/libredev-server/src/router.rs` — merged `crate::firewall::routes()`
  (user surface) and `crate::firewall::agent_routes(state)` (agent surface,
  same agent-service extension as `portforward::agent_routes`).
- `crates/libredev-server/src/authorization/model.rs` —
  `resources::AGENT_FIREWALL` constant.
- `crates/libredev-server/src/users/custom_roles/model.rs` —
  `PERMISSION_CATALOG` entry (`agent_firewall`: read/update).
- `crates/libredev-server/tests/openapi_inventory.rs` — MANIFEST entries
  classifying both firewall routers `Mount::Excluded` with the reason
  "mounted and live, reclassify as Api once `xtask openapi --write`
  regenerates the snapshot" (this lane is forbidden from touching generated
  files; the gate would otherwise fail on unmounted-snapshot routes).
- Site: `site/src/lib/components/app-shell.svelte` — shared shell edit
  (2026-12-23 nav completion): Audit-section entry
  `{ label: 'Network decisions', href: '/audit/network', permission:
  { action: 'read', resource: 'agent_firewall' } }` in the single `NAV`
  list (desktop aside + mobile drawer render the same gated snippet; the
  entry hides only on a definitive denial, closes the drawer on navigate,
  and marks active as a `/audit/…` child — all existing shared behavior),
  plus `CRUMB_NAMES.network = 'Network decisions'`. `agent_firewall` is the
  literal of `resources::AGENT_FIREWALL` (authorization/model.rs).
  Earlier the site lane also avoided all shared files; this nav entry was
  the one deliberately omitted item, now landed.

## Fixes in the 2026-12-23 compile-error pass

- `firewall/handlers.rs`: `routes`/`agent_routes` widened to `pub` (they were
  `pub(crate)` behind a `pub use` re-export → E0364 at `firewall/mod.rs:25`);
  removed unused `Extension`/`DateTime` imports; dropped a redundant
  `.into()` (clippy).
- `firewall/store.rs`: import `FirewallRule` from `libredev_agent_api`
  (it was re-imported through `policy` where it is private → E0603);
  generalized `internal()` to `&impl Display` so the serde encode error
  type-checks (E0308); removed the never-read `created_at` field from
  `PolicyRow` (dead-code warning).
- `firewall/policy.rs`: `validation()` helper widened to
  `field: impl Into<String>` so `format!` fields pass; CIDR validation keeps
  the trimmed input text verbatim (parse certifies, never rewrites); removed
  a leftover `canonical_cidr`/`store_row` indirection.
- `tests/firewall_pg.rs`: `decision_log` is an associated fn (call sites via
  `Fixture::decision_log`); `issue_session(user, …)` takes `&UserRecord`;
  auditor/foreign-org id helpers are async (no `block_on` in runtime);
  `grant_in(organization, …)` so the cross-tenant case grants in org B
  (roles bind to one org); owner fixture seeds the default org-member role
  (`org`-level `workspace/read`) exactly like `agents_startup_logs_pg`
  (product default role; RBAC untouched); added a session `owner_id`
  attribution assertion.

## Test status (2026-12-23 ~01:35 EST)

- `cargo test -p libredev-server --test firewall_pg` — 5 passed.
- `cargo test -p libredev-server --lib firewall` — 8 passed.
- `cargo test -p libredev-agent-api` — 18 passed (3 firewall engine tests).
- `cargo test -p libredev-server --test workspace_dormant_pg` — 2 passed
  (dormancy lane re-verification requested alongside this fix pass).
- `cargo check -p libredev-server --all-targets` — Finished, 0 errors; no
  error or warning mentions any firewall file.
- `cargo clippy -p libredev-server` — no firewall hits.
- `cargo test -p libredev-server --test openapi_inventory` — 3/4 pass; the
  remaining failure (`every_mounted_route_is_in_snapshot`) panics on the
  Template Builder lane's unclassified
  `templates/parameters.rs::routes` — that lane owns the classification and
  the xtask surface row; firewall routers are classified and do not trip it.

## Site test status (2026-12-23 ~02:05 EST)

- `npx vitest run src/lib/components/app-shell.test.ts` — new navigation
  contract (5 tests): audit_log Audit entry regression, the new entry's
  exact resource/action/href + ordering between Audit and Monitoring, the
  one-snippet-two-hosts desktop/mobile rule, breadcrumb label, active-state
  nesting.
- Timeline route test gained the nav/page label-consistency assertion; all
  firewall site files pass (44 tests across the 5 firewall/nav files).
- `npx vitest run` (site, full) — 100/101 files pass. The only failure is
  `src/lib/api/oauth2-apps.test.ts` (3 tests), a lane created mid-session
  (untracked, `?`/`&` query-join bug in its own module) — unrelated to and
  untouched by this lane.
- `npm run check` (svelte-check) — 0 errors, 0 mentions of any
  firewall/app-shell/network file (33 pre-existing warnings in 17 other
  files).
- Browser tests: the repo has no browser-test harness (no Playwright, no
  vitest browser mode; the site suite is node-environment). The nearest
  equivalents run here: `svelte/server` render tests for the timeline
  component and the executable-contract tests for shell/page sources.
- Server side after the migration steward's `0029→0032` rename:
  `cargo test -p libredev-server --test firewall_pg` 5/5 (the fixtures apply
  the full bundled chain — 38 dense migrations — and assert every one
  applied); `cargo test -p libredev-server --lib firewall` 8/8;
  `cargo test -p libredev-agent-api` 18/18. No code or test file referenced
  the old prefix (the only reference was this report, now updated).
