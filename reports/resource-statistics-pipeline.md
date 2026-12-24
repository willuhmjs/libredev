# Agent resource-statistics pipeline (0056)

Date: 2026-12-23
Status: code + migration + tests written; **nothing compiled or executed** in
this lane (write-only restriction). Validation battery listed at the bottom.

## Scope

Persist the agent's CPU/memory samples tenant-scoped, expose "current +
bounded recent history" through the **existing** authorized agent-detail read,
render it in the site's agent resource card, and make metadata collector
failures honest end to end (agent forwards its last good value; server stores
a sanitized `last_error`; reads project it instead of an empty
success-looking row). The CLI `stat` command is owned by another lane and was
not touched.

## Migration prefix: claim, collision, adjudication

- Re-audit before landing: chain contiguous `0001`–`0055`, `0056` free →
  claimed `0056_agent_resource_samples.sql` (21:21:55) with the claim + this
  steward handoff stated in the file header.
- Live collision: `0056_weekly_failed_build_digest.sql` landed 21:22:15 also
  claiming 0056 → invalid chain, surfaced by the surface owner.
- Adjudication (wave first-claimer rule): this lane keeps **0056** (earlier
  mtime + explicit claim + handoff). The digest lane renumbered to
  `0057_weekly_failed_build_digest.sql`.
- Post-adjudication re-audit (this session, 21:24+): 57 files, prefixes
  `0001`–`0057` unique and contiguous, zero duplicates. No rename of this
  lane's migration is required or performed.
- Steward handoff: the coordination report carries the same record; any
  future lane must re-audit disk at claim time rather than trusting a report,
  because two lanes both read "0056 free" inside a 20-second window.

## What landed

### Storage — `crates/libredev-db/migrations/0056_agent_resource_samples.sql`

- `agent_resource_samples`: one row per accepted stats report with the same
  tenant identity tuple `agent_stats` carries (`user_id`, `agent_id`,
  `workspace_id`, `template_id`) and server-clock `collected_at` (never the
  agent clock). Indexes on `(agent_id, collected_at DESC)` (read + sweep) and
  the identity tuple. CHECKs refuse NaN/±inf/negative CPU and negative memory
  at the storage boundary as the last line behind server sanitizers.
- `workspace_agent_metadata.last_error` (`text NULL`, CHECK ≤1024): sanitized
  single-line failure message for the key's latest collection; NULL = latest
  collection succeeded.
- **Retention is EXPLICIT and table-owned**: 24 h, enforced in the ingest
  path. This does NOT assume or resolve the open OQ2 partition/retention
  question on `agent_stats` (0004:288-290); `agent_stats` is untouched and
  the two tables may adopt different policies when OQ2 lands.

### Server

- `agents/resource_stats.rs` (new, registered in `agents/mod.rs`): declared
  policy constants (retention 24 h, recent window 1 h, cap 240 rows), CPU
  sanitizer (non-finite ⇒ refuse sample with a warn, never a fabricated zero;
  negatives clamp to 0), memory u64→i64 saturating widening,
  `record_sample` (insert + per-agent retention sweep, boundary inclusive),
  `fetch_agent_resource_stats` (current newest-in-retention, recent
  newest-first window+cap bounded, `retention_secs` projected). Includes
  sanitizer/policy unit tests.
- `agents/reports.rs`: `stats()` calls `record_sample` with the token-scoped
  `ResourceSampleIdentity` (context, never report content) and the
  "cpu/memory … no relational home yet" debug log is gone (metric-samples log
  kept); `metadata()` stores sanitized `last_error` via the upsert
  (`last_error = EXCLUDED.last_error`, so success clears it) and
  `sanitize_collector_error` (control chars → spaces, whitespace collapse,
  512-char bound with visible ellipsis, blank-but-present failure becomes
  `"collector failed"`) with unit tests.
- `agents/detail.rs`: `GET /agents/{agent_id}` populates
  `agent.resource_stats` after the workspace-read gate and the existence-
  hiding 404. No new route.
- `builds/store.rs`: fan-out rows carry `d.last_error`; `metadata_entry`
  projects `error: row.last_error.unwrap_or_default()`; the build fan-out
  `Agent` literal sets `resource_stats: None` (detail-only projection).
- `templates/resources.rs`: template-declaration `Agent` literal sets
  `resource_stats: None` (a declaration has no live samples).

### Types / agent / client / site

- `libredev-types/src/agents.rs`: additive `AgentResourceSample`,
  `AgentResourceUsage`, `AgentResourceStats`; `Agent.resource_stats:
  Option<AgentResourceStats>` with `serde(default, skip_serializing_if)` so
  non-detail surfaces omit the key honestly. Serde round-trip +
  absence/omission tests.
- `libredev-agent/src/metadata.rs`: `CollectorState.last_good` cache +
  `preserve_last_good` — success refreshes the cache (empty success included),
  failure forwards the last good value when the failure carries none, never
  fabricates a value the collector never produced, and fresh partial output
  on failure wins over the cache. Unit tests for all four behaviors.
- `libredev-client/src/resource_stats.rs` (registered in `lib.rs`):
  `get_agent_resource_stats(agent_id)` decoding the `{resource_stats}` slice
  of `GET /agents/{id}`; wiremock tests for projection decode, honest
  no-samples (`Some` stats, `current: null`), older-server absence (`None`),
  and 403/404 denials decoding as `Error::Api` (never a quiet no-data).
- `site/src/lib/api/agent-resource-stats.ts` + behavior test (hand-written
  slice; `types.gen.ts` regeneration belongs to the surface owner):
  `fetchAgentResourceStats` rides the existing detail route with
  `encodeURIComponent` id encoding.
- `site/src/lib/components/resource-agent.svelte`: accessible usage panel —
  distinct loading / forbidden (workspace-read) / error+retry / no-capability
  / no-data / current branches, `<meter>` + `aria-valuetext`, `<dl>` labels,
  `role="status"`/`role="alert"`, bounded recent history in a collapsible
  list, and the server-declared retention horizon rendered
  (`retention_secs`) — "no data" is always stated as no data, never zero.
  Source-contract test in `resource-agent.test.ts` (the
  `agent-ports.test.ts` pattern; component-level DOM testing-library mounts
  are not part of this suite's convention).

## Wire-shape decision

No new public route: the wave header anticipated a "likely NEW nested route",
and this lane deliberately does not add one — `resource_stats` is an additive
field on the existing `GET /agents/{agent_id}` projection, so RBAC
(workspace read), the existence-hiding 404, and rate limiting are inherited,
not duplicated. The OpenAPI surface/inventory registration is left to the
surface owner per the coordination rules; nothing here edits it.

## Tests written (NOT executed)

- `libredev-types/src/agents.rs`: serde round-trip; key absence/omission.
- `libredev-agent/src/metadata.rs`: last-good cache refresh, failure
  forwarding, no-prior-success honesty, partial-output preference.
- `libredev-server/src/agents/resource_stats.rs`: CPU/memory sanitizers,
  policy coherence (window ≤ retention, positive cap).
- `libredev-server/src/agents/reports.rs`: `sanitize_collector_error`
  (flattening, verbatim plain messages, truncation bound, blank failure).
- `libredev-client/src/resource_stats.rs`: 4 wiremock tests.
- `crates/libredev-server/tests/agent_resource_stats_pg.rs` (new, real PG):
  tenant-identity + server-clock stamps; agent isolation; current/recent
  newest-first with window bound; honest no-data; retention sweep (expired
  pruned, 5-min-inside-horizon kept, other agent's rows untouched by this
  agent's sweep); RBAC (unknown 404, foreign-org 403, grant-less 403, granted
  peer 200 with `resource_stats`); metadata failure→last-good+sanitized
  error→success-clears it (API projection and stored-NULL check).
- `site/src/lib/api/agent-resource-stats.test.ts`,
  `site/src/lib/components/resource-agent.test.ts`.

## Validation handoff — still required

Nothing was built or run in this lane. Required before merge:

1. `cargo fmt --check` / `cargo clippy` / `cargo check` across
   `libredev-types`, `libredev-agent`, `libredev-server`, `libredev-client`
   (the new `Agent` literal fields touch `builds/store.rs` and
   `templates/resources.rs` — every `Agent {` construction site was updated,
   a compile pass confirms completeness).
2. `cargo test -p libredev-types -p libredev-agent -p libredev-client` and
   the new server unit tests (`agents::resource_stats`, `agents::reports`).
3. `cargo test -p libredev-server --test agent_resource_stats_pg` (real PG;
   also exercises the full fresh migration chain through 0057).
4. `cargo test -p libredev-db` + `bash crates/libredev-db/migrations/validate.sh`
   (confirms the renumbered 0057 digest file validates in-sequence).
5. `pnpm -C site vitest run` for the two new site test files.
6. Surface owner: regenerate the OpenAPI site types; `resource_stats` will
   then appear in `types.gen.ts` without further site changes (the lane's
   hand-written slice stays compatible either way).
